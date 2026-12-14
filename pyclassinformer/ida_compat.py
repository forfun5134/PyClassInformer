"""Compatibility helpers shared by the PyClassInformer modules.

PyClassInformer tries to support IDA Pro 7.4 and later, but the IDAPython API
changed a lot between those releases:

  * IDA 8.5  : ida_struct / ida_enum started to move into ida_typeinf
  * IDA 9.0  : ida_struct / ida_enum were removed completely.  A "struct id"
               is now a plain type id (tid) handled by ida_typeinf
  * IDA 9.2  : IDA switched from PyQt5 to PySide6
  * IDA 9.3  : ida_kernwin.get_chooser_rows() may crash with GCRF_ALL on some
               chooser states
  * IDA 9.5  : Qt 6.12, XrefsTo() also reports pointers to Thumb functions
               (see ida_xref.XREF_EXACT), and add_struc_member() returns
               ida_typeinf.TERR_* codes

The helpers below isolate those differences.  Most importantly, RTTI
structures are described here by a small, version independent specification:

    members = [
        {"name": "pTypeDescriptor", "kind": MEMBER_PTR, "target": "RTTITypeDescriptor"},
        ...
    ]

The byte offsets of the members are computed in Python, so *parsing never
depends on IDA's structure layout*.  Applying the structure to the database
is a best effort cosmetic step: if the struct/type API is unavailable or
changed, the parser keeps working and the user only loses the nice listing.
"""

import idc
import ida_auto
import ida_bytes
import ida_funcs
import ida_idaapi
import ida_loader
import ida_nalt
import ida_typeinf


def database_key():
    """A name for the database this session has open, ``""`` when it cannot be
    asked.

    ``get_path()`` is "Get the file path" and answers ``PATH_TYPE_IDB``, the
    "full path of IDB file" (loader.hpp:1069-1072, the enum at :1064), with a
    promise that it "never returns nullptr".  An IDA too old to have it, and
    the offline harness, answer ``""`` -- one key for the whole session, which
    is how the said-once flags behaved before round 137.
    """
    try:
        return ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
    except Exception:
        return ""


class SaidOnce(object):
    """A set of things already said, forgotten when another database is opened.

    Every "say it once" line of the plugin -- the analysis that did not finish,
    the context menu IDA refused, the folder that could not be made -- is worth
    one line per run and not one per class (rounds 90-135).  The flags that hold
    them were module-level sets, so they lived for the whole *session*: open a
    second database and its problem was never printed, because the first
    database had already said it (round 137).  A key from `database_key()`
    decides when to forget, so the set behaves like the set it replaces while
    the same database is open.

    The key is read once per call and not cached for the session: switching
    databases *is* the event this class exists for.
    """

    def __init__(self):
        self.key = None
        self.items = set()

    def _bucket(self):
        key = database_key()
        if key != self.key:
            self.key = key
            self.items = set()
        return self.items

    def __contains__(self, item):
        return item in self._bucket()

    def add(self, item):
        self._bucket().add(item)

    def clear(self):
        """Forget everything, the way a new database does (the harness calls it)."""
        self.items = set()
        self.key = None

    def __len__(self):
        return len(self._bucket())


# --------------------------------------------------------------------------
# The width of a pointer
# --------------------------------------------------------------------------
#: The width of a pointer in a database of each bitness (round 228).  It was
#: written at three places -- twice in ``create_struct()`` and twice in
#: ``pci_utils.utils.__init__`` -- and a database whose pointers changed size
#: would have found one of them unchanged.  Both modules read it here now.
PTR_SIZE_32 = 4
PTR_SIZE_64 = 8


def ptr_size(x64):
    """The width of a pointer: eight bytes in a 64-bit database, four in a 32-bit."""
    return PTR_SIZE_64 if x64 else PTR_SIZE_32


# --------------------------------------------------------------------------
# Member kinds used by the RTTI structure description
# --------------------------------------------------------------------------
#: A 4 byte integer (signature, offset, cdOffset, numBaseClasses, mdisp, ...)
MEMBER_DWORD = 0
#: A pointer stored as an image base relative value on x64 (4 bytes) and as an
#: absolute pointer on x86 (4 bytes as well).
MEMBER_PTR = 1
#: A real pointer sized pointer on both x86 and x64 (8 bytes on IDA64).
MEMBER_PTR_FULL = 2
#: A zero sized member that represents the NUL terminated name that follows
#: the fixed part of RTTITypeDescriptor.
MEMBER_STRLIT = 3

_MEMBER_SIZE_X86 = {
    MEMBER_DWORD: 4,
    MEMBER_PTR: 4,
    MEMBER_PTR_FULL: 4,
    MEMBER_STRLIT: 0,
}
_MEMBER_SIZE_X64 = {
    MEMBER_DWORD: 4,
    MEMBER_PTR: 4,
    MEMBER_PTR_FULL: 8,
    MEMBER_STRLIT: 0,
}


# --------------------------------------------------------------------------
# Version detection
# --------------------------------------------------------------------------
def get_sdk_version():
    """Return the SDK version number (760 for 7.6, 900 for 9.0, 950 for 9.5).

    ``pro.h:36`` defines ``IDA_SDK_VERSION`` as a macro; IDAPython exports it as
    ``ida_pro.IDA_SDK_VERSION`` (it is in the 9.5 export list of that module).
    A few builds also had it in ``ida_idaapi``, so both are asked.
    """
    for module_name in ("ida_pro", "ida_idaapi"):
        try:
            module = __import__(module_name)
        except ImportError:
            continue
        try:
            ver = int(getattr(module, "IDA_SDK_VERSION", 0) or 0)
        except (TypeError, ValueError):
            ver = 0
        if ver > 0:
            return ver
    return 0


def get_ida_version():
    """Return the IDA version as a ``(major, minor)`` tuple.

    The SDK number is preferred over ``get_kernel_version()`` because the latter
    returns a string.
    """
    ver = get_sdk_version()
    if ver > 0:
        return (ver // 100, (ver % 100) // 10)

    # very old or exotic builds: fall back to the kernel version string
    try:
        import ida_kernwin
        parts = [int(x) for x in ida_kernwin.get_kernel_version().split(".")]
        return (parts[0], parts[1] if len(parts) > 1 else 0)
    except Exception:
        return (0, 0)


IDA_VERSION = get_ida_version()
#: IDA 9.0 removed ida_struct / ida_enum and made structures plain types
#: (the 9.2, 9.4 and 9.5 SDKs have no ida_struct.py / ida_enum.py)
IS_IDA_9_OR_LATER = IDA_VERSION >= (9, 0)

try:
    import ida_struct
    #: True on IDA <= 8.4 (the module was removed in IDA 9.0)
    HAS_IDA_STRUCT = ida_struct is not None
except ImportError:
    ida_struct = None
    HAS_IDA_STRUCT = False


def has_module(name):
    """Return True if the given ``ida_*`` module can be imported."""
    try:
        __import__(name)
        return True
    except ImportError:
        return False


# --------------------------------------------------------------------------
# Cross references
# --------------------------------------------------------------------------
#: IDA 9.5 added ida_xref.XREF_EXACT.  With it, XrefsTo() no longer reports
#: pointers to Thumb/MIPS16 functions (function address + 1) as references to
#: the function.  Older versions do not have the flag, hence 0.
XREF_EXACT = getattr(__import__("ida_xref"), "XREF_EXACT", 0)


def xref_flags(base_flags=0, exact=True):
    """Return xref flags with ``XREF_EXACT`` added when it is available."""
    if exact:
        return base_flags | XREF_EXACT
    return base_flags


def get_imagebase():
    return ida_nalt.get_imagebase()


# --------------------------------------------------------------------------
# Structures / types
# --------------------------------------------------------------------------
class StructInfo(object):
    """Description of a structure that PyClassInformer relies on.

    ``offsets`` is computed in Python from the spec and therefore is always
    available, even when applying the layout to the database failed.
    """

    __slots__ = ("name", "tid", "size", "offsets", "backend", "applied")

    def __init__(self, name, size, offsets, tid=ida_idaapi.BADADDR, backend="none"):
        self.name = name
        self.size = size
        self.offsets = offsets
        self.tid = tid
        self.backend = backend
        #: True when the type is known to IDA (so it can be applied to bytes)
        self.applied = tid != ida_idaapi.BADADDR

    def offset(self, member, default=None):
        return self.offsets.get(member, default)

    def __bool__(self):
        return self.size > 0

    __nonzero__ = __bool__

    def __repr__(self):
        return "<StructInfo %s size=%d tid=%s backend=%s>" % (
            self.name, self.size, self.tid, self.backend)


def compute_layout(members, x64):
    """Compute member offsets and the struct size from a member spec."""
    sizes = _MEMBER_SIZE_X64 if x64 else _MEMBER_SIZE_X86
    offsets = {}
    offset = 0
    for m in members:
        offsets[m["name"]] = offset
        offset += sizes[m["kind"]]
    return offsets, offset


def _tinfo_by_name(name):
    """Load the named type ``name`` (struct) as a tinfo_t, or None."""
    tif = ida_typeinf.tinfo_t()
    try:
        if tif.get_named_type(None, name):
            return tif
    except Exception:
        pass
    # IDA 9.x documents get_named_type_tid() as the replacement for
    # ida_struct.get_struc_id(); use it as a second chance
    try:
        tid = ida_typeinf.get_named_type_tid(name)
        if tid is not None and tid != ida_idaapi.BADADDR:
            tif = ida_typeinf.tinfo_t(tid=tid)
            if tif.is_struct():
                return tif
    except Exception:
        pass
    return None


def save_type(tif, name):
    """Persist ``tif`` under ``name`` (public wrapper of the internal helper)."""
    return _save_tinfo(tif, name)


def get_named_tinfo(name):
    """Public helper: the named type ``name`` as a tinfo_t, or None."""
    return _tinfo_by_name(name)


def base_class_names(tif):
    """Return ``[(offset, name)]`` of the base classes of ``tif``, best effort.

    IDA keeps inheritance as members of the UDT: ``udm_t.is_baseclass()`` marks
    them and ``udm.type`` is the base class type.  A PDB brings exactly these
    types in, so they can name the base classes of a class whose in-binary
    hierarchy cannot be read.

    Never raises: a type that is not a UDT, an IDA that does not have the API,
    or a member whose type has no name all just mean "no base class here".
    """
    result = []
    if tif is None:
        return result
    try:
        if not tif.is_struct():
            return result
        udt = ida_typeinf.udt_type_data_t()
        if not tif.get_udt_details(udt):
            return result
    except Exception:
        return result

    for udm in udt:
        try:
            is_base = getattr(udm, "is_baseclass", None)
            if is_base is None or not is_base():
                continue
            name = None
            base = getattr(udm, "type", None)
            getter = getattr(base, "get_type_name", None)
            if getter is not None:
                name = getter()
            if not name:
                # a base class member usually has no name of its own
                name = getattr(udm, "name", "") or None
            if not name:
                continue
            result.append((getattr(udm, "offset", 0) // 8, name))
        except Exception:
            continue
    result.sort(key=lambda item: (item[0], item[1]))
    return result


def _udm_index(tif, member_name):
    udt = ida_typeinf.udt_type_data_t()
    if not tif.get_udt_details(udt):
        return -1
    for i, udm in enumerate(udt):
        if udm.name == member_name:
            return i
    return -1


def _ptr_to(tif_target, ptr32=False, array=False):
    """Build ``target *``, ``target *__ptr32`` or an array of them."""
    if ptr32:
        ptd = ida_typeinf.ptr_type_data_t()
        ptd.obj_type = tif_target
        ptd.taptr_bits = ida_typeinf.TAPTR_PTR32
        result = ida_typeinf.tinfo_t()
        if not result.create_ptr(ptd):
            return None
    else:
        result = ida_typeinf.tinfo_t()
        if not result.create_ptr(tif_target):
            return None
    if array:
        arr = ida_typeinf.tinfo_t()
        if arr.create_array(result):
            return arr
    return result


def _void_tinfo():
    return ida_typeinf.tinfo_t(ida_typeinf.BT_VOID)


def _set_member_type(tif, member_name, target_name, x64, array=False, full_ptr=False):
    """Give a pointer member a proper pointer type and offset representation."""
    idx = _udm_index(tif, member_name)
    if idx < 0:
        return False

    target = None
    if target_name:
        target = _tinfo_by_name(target_name)
    if target is None:
        target = _void_tinfo()

    ptr32 = x64 and not full_ptr
    new_type = _ptr_to(target, ptr32=ptr32, array=array)
    if new_type is None:
        return False

    repr_t = None
    try:
        if x64 and not full_ptr:
            # the member stores an image base relative value
            repr_t = build_val_repr(
                ida_typeinf.FRB_OFFSET, ida_nalt.REF_OFF64 | ida_nalt.REFINFO_RVAOFF)
        elif not x64:
            repr_t = build_val_repr(ida_typeinf.FRB_OFFSET, ida_nalt.REF_OFF32)
    except Exception:
        repr_t = None

    try:
        if not tif.set_udm_type(idx, new_type, 0, repr_t):
            return False
    except Exception:
        # older IDA versions do not accept a value representation here; the
        # type itself is still worth applying
        try:
            if not tif.set_udm_type(idx, new_type):
                return False
        except Exception:
            return False
    return True


def build_val_repr(vtype=ida_typeinf.FRB_OFFSET, flags=ida_nalt.REF_OFF64):
    """Create a ``value_repr_t`` for offset style members (IDA 8.x and later)."""
    vrepr = ida_typeinf.value_repr_t()
    vrepr.set_vtype(vtype)
    vrepr.ri.init(flags)
    return vrepr


def get_func_comment(ea, repeatable):
    """The (repeatable) function comment at ``ea``; ``""`` without a function.

    IDA 9.5 marks ``get_func_cmt(func_t *pfn, bool rptble)`` as
    ``IDA_DEPRECATED`` and points at ``get_func_cmt_ea(ea_t, bool)``
    ("Use get_func_cmt_ea() for safer access", funcs.hpp:390 -- the declaration
    of the deprecated one is :392, the replacement :958).  The address form is
    used when the running IDA has it, and the ``func_t *`` form stays as the
    fallback for older versions (the same pattern as ``ida_xref.XREF_EXACT``).
    ``pci_port`` and ``pci_annotate`` both write function comments, so both go
    through here.
    """
    getter = getattr(ida_funcs, "get_func_cmt_ea", None)
    if getter is not None:
        return getter(ea, repeatable) or ""
    func = ida_funcs.get_func(ea)
    if func is None:
        return ""
    return ida_funcs.get_func_cmt(func, repeatable) or ""


def set_func_comment(ea, text, repeatable):
    """Write a function comment; ``False`` when there is no function or IDA says no.

    The address form (``set_func_cmt_ea``, funcs.hpp:968) is preferred over the
    deprecated ``set_func_cmt(func_t *, ...)`` (funcs.hpp:401), like above.
    """
    setter = getattr(ida_funcs, "set_func_cmt_ea", None)
    if setter is not None:
        return bool(setter(ea, text, repeatable))
    func = ida_funcs.get_func(ea)
    if func is None:
        return False
    return bool(ida_funcs.set_func_cmt(func, text, repeatable))


def wait_for_analysis():
    """``(done, why not)`` of ``auto_wait()`` -- the two ways it can fail.

    ``auto_wait()`` is "Process everything in the queues and return true",
    ``\\return false if the user clicked cancel`` (auto.hpp:234-238; the
    declaration is :238).  A ``False`` means the queues were not emptied, so the
    bytes the parser is about to read may not be typed yet -- and a raise means
    the same thing.  Both are answers the caller has to see: it used to call the
    function for its side effect only (round 101).
    """
    try:
        if ida_auto.auto_wait():
            return (True, "")
    except Exception as e:
        return (False, "auto_wait() raised {}: {}".format(type(e).__name__, e))
    return (False, "auto_wait() answered False: the analysis was cancelled")


def func_start(ea):
    """The start address of the function containing ``ea``; ``BADADDR`` if none.

    ``get_func(ea_t)`` hands out a ``func_t *`` and is ``IDA_DEPRECATED`` in
    9.5 ("Use get_func_start() or get_func_entry_info() for safer access",
    funcs.hpp:324, declaration :326).  ``get_func_start()`` returns the same
    address that ``get_func(ea)->start_ea`` used to (:822, "if ea is in a tail
    chunk, returns the owning function's start address"), so the callers that
    only ever wanted the address -- "is there a function here?", "which one?" --
    need nothing else.  Older IDAs have no address form, so the pointer call
    stays as the fallback.
    """
    getter = getattr(ida_funcs, "get_func_start", None)
    if getter is not None:
        return getter(ea)
    func = ida_funcs.get_func(ea)
    return func.start_ea if func is not None else ida_idaapi.BADADDR


def func_name(ea):
    """The name of the function at ``ea``, and ``""`` when there is none.

    ``get_func_name()`` fills a ``qstring`` and answers with the *length* of the
    name -- "``\return`` length of the function name" (funcs.hpp:516) -- so an
    address outside every function is a length of zero: the empty answer.  The
    model answered ``None``, and the four call sites that tested ``is None`` were
    then testing a shape the SDK does not promise (round 85).  Whether the
    wrapper turns zero into ``""`` or ``None`` is not written down -- the export
    list has the name and no signature -- so this answers ``""`` and every caller
    tests the answer as a value.
    """
    return ida_funcs.get_func_name(ea) or ""


def name_kind(ea):
    """Which kind of name the database holds at ``ea``: dummy, auto, user, None.

    ``ida_bytes.has_dummy_name()`` -- "Does the current byte have dummy
    (auto-generated, with special prefix) name?" (bytes.hpp:927) --
    ``has_auto_name()`` -- "auto-generated (no special prefix)" (``:933``) -- and
    ``has_user_name()`` -- "user-specified" (``:943``).  All three are one
    comparison of ``F & FF_ANYNAME``, so one call answers which kind it is.
    ``get_full_flags()`` documents ``0`` for an address "not present in the
    program" (bytes.hpp:287-289): no flags, no name, so none of the three -- that
    is ``None`` too, and nothing here has to catch.

    This module asks because the answer is the database's, not a guess from the
    first characters of a name: an analyst's ``sub_parse_header`` reads exactly
    like IDA's ``sub_140001000``, and an auto name need not carry a prefix at all
    (round 83).  ``None`` means this IDA cannot be asked -- the predicates or
    ``get_full_flags()`` are missing -- and the caller keeps its own guess.
    """
    get_flags = getattr(ida_bytes, "get_full_flags", None)
    dummy = getattr(ida_bytes, "has_dummy_name", None)
    auto = getattr(ida_bytes, "has_auto_name", None)
    user = getattr(ida_bytes, "has_user_name", None)
    if None in (get_flags, dummy, auto, user):
        return None
    flags = get_flags(ea)
    if dummy(flags):
        return "dummy"
    if auto(flags):
        return "auto"
    if user(flags):
        return "user"
    return None


def as_text(value, default=""):
    """Return ``value`` as a ``str``.

    IDA 9.0 turned most of the string getters (segment names and classes,
    processor names, ...) into ``str`` getters.  A comparison such as
    ``get_segm_class(seg) == "CODE"`` silently fails when the returned object is
    ``bytes`` (older IDAs, processor modules that were not updated), so every
    name that is compared with a literal goes through this helper.
    """
    if value is None:
        return default
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, str):
        return value
    return str(value)


#: where "this session registered it" is remembered.  ``register_action()`` and
#: ``attach_action_to_menu()`` answer a bool and nothing else: a False cannot
#: tell "another plugin already has this name" from "this plugin registered it a
#: moment ago, and IDA reloads a plugin when it is loaded again" (round 88).
#:
#: It is *not* a module-level set: ``ida_idaapi.require()`` reloads the module it
#: is given -- "In case the module doesn't exist, it 'import's it, and if it does
#: exist, 'reload()'s it" (py_idaapi.py:60) -- and this module is required by the
#: ones that register actions (pci_port.py:107, pci_annotate.py:41), so a plugin
#: reload re-executes this file.  A set defined here would come back empty while
#: IDA still holds the actions, and the plugin's own menu entries would be
#: reported as somebody else's (round 89).  ``ida_kernwin`` is the one module in
#: this story that is not reloaded, so the record hangs off it.
_REGISTRY = "_pyclassinformer_registered"


def _registry():
    """The names and (menu path, name) pairs this session registered."""
    import ida_kernwin
    record = getattr(ida_kernwin, _REGISTRY, None)
    if record is None:
        record = {"actions": set(), "attaches": set()}
        setattr(ida_kernwin, _REGISTRY, record)
    return record


#: the menu this plugin creates for its seven entries (round 116).
#:
#: It used to attach them to ``Edit/Plugins/``, which IDA documents as something
#: not to do: "You should not change top level menu, or the Edit,Plugins
#: submenus." (kernwin.hpp:5739-5741, the note on ``attach_action_to_menu()``).
#: A real IDA 9.5 answered "success" to every attach into that submenu and drew
#: three of the seven entries -- which is that sentence taking effect, not a bug
#: in this project's reading of the answers.  The SDK's own example creates a
#: menu and attaches into it (plugins/idapython/examples/ui/misc/add_menus.py:22),
#: so this
#: plugin does the same.
MENU_NAME = "pyclassinformer"
MENU_LABEL = "PyClassInformer"
MENU_PATH = MENU_LABEL + "/"


def create_the_menu(menu_name=MENU_NAME, menu_label=MENU_LABEL, near="View"):
    """Create this plugin's menu in the menu bar; ``(ok, why)``.

    ``create_menu()`` is "``\\return`` success" (kernwin.hpp:5719, the declaration
    is :5720) and takes the name (which "must be unique", :5716), the label, and
    where to insert it (:5718).  A top-level menu: ``menupath`` is "resolved
    ... by its name" first, and if the menu it names is in the menubar then the
    new menu "will be inserted in the menubar **before** it" (kernwin.hpp:5699-
    5701) -- so ``"View"`` puts *PyClassInformer* just before *View*, which is
    where a real IDA 9.5 put it (docs/real-ida-checks.md 9.78) and what the
    SDK's own example does (:5707 inserts a submenu, :5715 appends to the menu
    bar when the path does not resolve).

    A ``False`` is not an error this plugin can act on: the usual cause is the
    previous load's menu, which is still there and is the one to use ("must be
    unique" is what makes the second call answer ``False``).  So the caller says
    nothing about it and lets the entries' own answers speak.
    """
    import ida_kernwin
    try:
        ok = bool(ida_kernwin.create_menu(menu_name, menu_label, near))
    except Exception as e:
        return (False, "{}: {}".format(type(e).__name__, e))
    # a ``False`` is the previous load's menu, which is the one to use: the name
    # "must be unique" (:5716), and a reload is the normal way this plugin is
    # updated.  It is not an error and it is not said.
    return (ok, "")


def delete_the_menu(menu_name=MENU_NAME):
    """Delete this plugin's menu; ``True`` when IDA says it did.

    ``delete_menu()`` is "``\\return`` success" (kernwin.hpp:5731, the
    declaration is :5732).  Called from the teardown that owns the entries, for
    the same reason the entries are taken out: a menu nobody owns is a menu of
    dead entries.
    """
    import ida_kernwin
    try:
        return bool(ida_kernwin.delete_menu(menu_name))
    except Exception:
        return False


def register_menu_action(name, label, handler, menu_path, menu_flags, icon=-1,
                         tooltip=None):
    """Register an action and attach it to a menu; ``(ok, why)``.

    Both calls answer "``\\return`` success" -- ``register_action()``
    (kernwin.hpp:5645, the declaration is :5647) and ``attach_action_to_menu()``
    (:5752, :5754) -- and the SDK's own helper does the whole sequence, including
    the cleanup: "if ( !attach_action_to_menu(...) ) { unregister_action(name);
    return false; }" (``register_and_attach_to_menu()``, :5821-5827).  An action
    that never reached a menu is a name nobody can invoke, so it is not left
    behind here either.

    ``why`` is a sentence for the caller's warning: the name is still taken
    after one attempt to take it back, or the menu entry could not be added.  A
    ``False`` for a name this session registered *before* (a second load) is not
    an error, and it is not the end of it either: the name is taken back and
    registered again, so the handler that is registered is the one this load
    made, not the object the previous load left there (round 105).  An
    already-attached pair is not an error at all.
    """
    import ida_kernwin
    record = _registry()
    # ``tooltip`` defaults to the label (what the port and export actions do);
    # ``icon`` is "an optional icon ID to use" (kernwin.hpp:5072, ``-1`` for
    # none).  The plugin entry passes both: its label is the menu text, which is
    # grouped with the six others under "PyClassInformer: ..." (round 104), and
    # its tooltip is the plugin's name.
    desc = ida_kernwin.action_desc_t(name, label, handler, None,
                                     label if tooltip is None else tooltip, icon)
    registered = bool(ida_kernwin.register_action(desc))
    if not registered:
        # A False is "somebody holds that name", and the holder is one of three:
        # this session (a reload, and the handler it registered is the *old*
        # module's object -- an update must replace it, not keep it), an older
        # copy of the plugin that the record does not know (a reload after the
        # files were replaced is how a plugin is updated at all), or another
        # plugin.  These names are this plugin's namespace, and the entry of the
        # plugin's own action is taken back the same way before it is registered,
        # so the name is taken back once here and the registration retried; a
        # second False is somebody else's name, and then the caller says so
        # (rounds 104 and 105).
        #
        # The take-back is `unregister_menu_action()`, not a bare
        # `unregister_action()`: the latter is documented as "Delete a
        # previously-registered action" (:5653) and *not* as dropping the entry
        # it is attached to, while `detach_action_from_menu()` is documented
        # ("``\\return`` success", :5763).  Detaching first means a reload cannot
        # leave two menu items for one action, whether or not IDA takes the old
        # one down (round 106).
        try:
            unregister_menu_action(name, menu_path)
            registered = bool(ida_kernwin.register_action(desc))
        except Exception:
            registered = False
        if not registered:
            return (False, "another action may already be using that name -- an "
                           "older copy of PyClassInformer that is still loaded is "
                           "the usual cause, and restarting IDA is the way out")
    record["actions"].add(name)
    if bool(ida_kernwin.attach_action_to_menu(menu_path, name, menu_flags)):
        record["attaches"].add((menu_path, name))
        return (True, "")
    if (menu_path, name) in record["attaches"]:
        return (True, "")            # attached by an earlier load of this plugin
    if registered:
        # the SDK's helper does this: an action without its menu entry is only a
        # name (kernwin.hpp:5823-5826)
        ida_kernwin.unregister_action(name)
        record["actions"].discard(name)
    return (False, "its menu entry could not be added")


def unregister_menu_action(name, menu_path):
    """Detach an action from its menu and unregister it (nothing is reported)."""
    import ida_kernwin
    record = _registry()
    ida_kernwin.detach_action_from_menu(menu_path, name)
    ida_kernwin.unregister_action(name)
    record["actions"].discard(name)
    record["attaches"].discard((menu_path, name))


def action_label_in_ida(name):
    """The label IDA itself answers for ``name``.

    ``get_action_label()`` is "``\\return`` success" and takes the label as an
    *out* parameter (kernwin.hpp:6235-6240); in Python the SWIG
    ``%apply qstring *result { qstring *label }`` (swig/kernwin.i:14) makes it a
    result, and IDA answers ``None`` for a name it does not have.  ``False``
    means this IDA has no such call at all (7.x), which is not the same answer.

    This is the one question about an action IDA can answer at all -- whether
    the *name* exists, and with which label -- and the record below cannot
    replace it: the record says what this session did, this says what IDA has
    now (round 109).

    The answers are normalised, because the SWIG ``result`` typemap that turns
    the out parameter into a return value is not in the published SDK -- only
    the ``%apply qstring *result { qstring *label }`` that asks for it
    (swig/kernwin.i:14) is -- so a refusal may come back as ``None`` *or* as an
    empty string, and a build without the typemap would answer the C++
    ``bool``:

    - ``False``: this IDA has no ``get_action_label()`` at all (7.x);
    - ``None``: IDA has no action of that name (``None``, or an empty label);
    - ``True``: IDA has the action, but the label came back as something other
      than a string (an empty label would be the only other reading, and an
      action without a label is not a thing IDA makes);
    - a string: the label IDA has.
    """
    import ida_kernwin
    getter = getattr(ida_kernwin, "get_action_label", None)
    if getter is None:
        return False
    label = getter(name)
    if isinstance(label, str):
        return label or None
    return None if not label else True


def menu_action_state(name, menu_path):
    """``(registered, attached)`` for this session's record of an action.

    Not a question to IDA: the action API answers ``register_action()`` and
    ``attach_action_to_menu()`` and nothing else -- there is no "is this action
    in a menu" call, and ``get_action_label()`` says only that the *name* is
    taken (kernwin.hpp:6235-6240).  So this reports what
    :func:`register_menu_action` was told, which is the thing a missing entry
    has to be explained with: a name that was never registered is a name that
    was refused (and the warning says why), and a name registered but not
    attached is one that fell out of the menu (round 103).
    """
    record = _registry()
    return (name in record["actions"], (menu_path, name) in record["attaches"])


def entry_is_there(name, menu_path):
    """True only when the record *and* IDA say this menu entry is there.

    Two questions, and both are needed (round 112).  ``menu_action_state()`` is
    this session's record of what it registered and attached;
    ``action_label_in_ida()`` is what IDA has now.  The record alone cannot see
    what the user sees: a copy of the plugin written before round 103 takes the
    entries down with ``ida_kernwin.detach_action_from_menu()`` and
    ``ida_kernwin.unregister_action()`` *directly*, so the record goes on saying
    "attached" about a name IDA no longer has -- and a repair that asked the
    record found nothing to repair, and said nothing (which is what round 111
    did, and why its own test passed: the thief in that test was
    ``unregister_menu_action()``, the one function that does clean the record).

    No call answers whether an action is in a menu (kernwin.hpp:6235-6240 says
    only that the *name* is taken, see :func:`menu_action_state`), so a name
    IDA still has is the most that can be asked of it -- the same two answers
    ``report_menu_entries()`` prints side by side.
    """
    registered, attached = menu_action_state(name, menu_path)
    if not (registered and attached):
        return False
    # ``False`` is an IDA without get_action_label() at all (7.x), which is not
    # a missing action: only ``None`` is "IDA has no action by that name"
    return action_label_in_ida(name) is not None


def attach_to_menu_again(name, menu_path, menu_flags):
    """Take the item out of the menu and put it back; ``(detached, attached)``.

    This is the one thing that can be *done* about the gap ``entry_is_there()``
    cannot see (round 115).  No call answers whether an action is *in a menu*:
    ``get_action_label()`` says only that the name is taken (:6235-6240), and a
    real IDA 9.5 answered ``True`` for all seven entries, had a label for all
    seven, and still showed three of them in *Edit/Plugins* (the paste of round
    114).  An answer of ``True`` says the call was accepted, not that an item is
    drawn, so the state that matters cannot be read -- it has to be written
    again.

    ``detach_action_from_menu()`` is "``\\return`` success" (kernwin.hpp:5766,
    the declaration is :5768) and ``attach_action_to_menu()`` is the same
    (:5752, :5754), so both answers are returned and the caller says which one
    was refused.  ``None`` is a call that raised: the two are separate calls, and
    the second has to run even when the first one fails -- a detach that raises
    leaves nothing behind to undo, while a skipped attach leaves the entry out of
    the menu.

    The record is updated with the answer, for the same reason
    :func:`register_menu_action` updates it: a ``False`` here means the entry is
    not in the menu, and the banner must not go on claiming it is.
    """
    import ida_kernwin
    record = _registry()
    try:
        detached = bool(ida_kernwin.detach_action_from_menu(menu_path, name))
    except Exception:
        detached = None
    try:
        attached = bool(ida_kernwin.attach_action_to_menu(menu_path, name,
                                                          menu_flags))
    except Exception:
        attached = None
    if attached:
        record["attaches"].add((menu_path, name))
    elif detached is True:
        # out of the menu and not put back: the one case in which a ``False``
        # *is* evidence.  A ``False`` for the attach alone is not -- an attach of
        # a pair that is already attached is a refusal too, and the SDK does not
        # say which of the two a ``False`` is (this is why the answer is returned
        # and said, rather than acted on).
        record["attaches"].discard((menu_path, name))
    return (detached, attached)


def chcol(name, default=0):
    """Resolve a ``CHCOL_*`` constant, which not every IDA spells in one place.

    Some versions expose the chooser column types on ``ida_kernwin.Choose`` and
    others on the ``ida_kernwin`` module, so a column flag has to be looked up
    rather than frozen into the source: the value of the IDA the plugin was
    written on is not the value of the IDA it runs on.

    One definition for both choosers since round 194 -- the tree and the list
    each had an identical copy, and the copy in the list pointed at the one in
    the tree instead of using it.
    """
    import ida_kernwin
    for obj in (getattr(ida_kernwin, "Choose", None), ida_kernwin):
        if obj is None:
            continue
        value = getattr(obj, "CHCOL_" + name, None)
        if value is not None:
            return value
    return default


#: ``jump_to()`` that was refused, said once per database -- one record for
#: every surface since round 194 (the tree and the list each had their own, so
#: the sentence "said once" could be printed twice in one database)
JUMP_SAID = SaidOnce()


def jump_to_and_say(ea):
    """Double-click a row: jump to ``ea``, say it once if IDA refuses.

    ``jumpto()`` answers "success" (kernwin.hpp:5335) and the answer used to be
    thrown away: the cursor did not move and nothing said why (round 90).  The
    record is ``JUMP_SAID``, which is forgotten when another database is opened
    (round 137), and there is one of it for the whole plugin: a refused jump is
    one event, however many windows offer the row that asks for it.
    """
    if jump_to(ea):
        return True
    if "said" not in JUMP_SAID:
        JUMP_SAID.add("said")
        print("[PyClassInformer] Warning: could not jump to {:#x} (jumpto() answered "
              "False). The cursor did not move.".format(ea))
    return False


def jump_to(ea):
    """Move the cursor to ``ea``; ``False`` when IDA would not go there.

    ``jumpto()`` is "``\return`` success" (kernwin.hpp:5335; the declaration is
    :5337): "Jump to the specified address (::ui_jumpto)", ``opnum`` -1 is
    "don't change x coord" (:5333), ``uijmp_flags`` is a ``UIJMP_`` flag (:5334).
    The two choosers called it and threw the answer away, so a double-click whose
    jump was refused moved the cursor nowhere and said nothing about it
    (round 90).

    ``idc.jumpto`` is the same function (idc.py:573) -- it is an assignment, not
    a definition, which is why a scan for ``def`` misses it.
    """
    import ida_kernwin
    return bool(ida_kernwin.jumpto(ea))


def terr_ok(rc):
    """Interpret a ``terr_t``/bool return value of a type API call.

    Some of the type APIs return ``bool`` in IDAPython, others return a
    ``terr_t`` where *zero* means success - ``if rc:`` is wrong for the latter.
    """
    if isinstance(rc, bool):
        return rc
    if isinstance(rc, int):
        return rc == getattr(ida_typeinf, "TERR_OK", 0)
    return bool(rc)


def _save_tinfo(tif, name):
    """Persist changes made to a named type.  Returns True on success."""
    try:
        return terr_ok(tif.set_named_type(None, name, ida_typeinf.NTF_REPLACE))
    except TypeError:
        try:
            return terr_ok(tif.set_named_type(None, name))
        except Exception:
            return False
    except Exception:
        return False


def _create_struct_legacy(name, members, x64):
    """Create the structure with the idc structure API (IDA 7.x - 9.5)."""
    for api in ("add_struc", "add_struc_member", "get_struc_id"):
        if not hasattr(idc, api):
            return None

    old = idc.get_struc_id(name)
    if old != ida_idaapi.BADADDR:
        idc.del_struc(old)

    # idc.add_struc() documents "-1 if can't define structure type" (idc.py:4139)
    # but the 9.x implementation returns BADADDR instead (idc.py:4151), so both
    # have to be treated as a failure.  The documented index is -1.
    sid = idc.add_struc(-1, name, False)
    if sid is None or sid in (-1, ida_idaapi.BADADDR):
        return None

    ptr_type = ida_bytes.FF_QWORD if x64 else ida_bytes.FF_DWORD
    width = ptr_size(x64)

    refused = []
    for m in members:
        kind = m["kind"]
        mname = m["name"]
        if kind == MEMBER_DWORD:
            code = idc.add_struc_member(sid, mname, -1,
                                        ida_bytes.FF_DATA | ida_bytes.FF_DWORD, -1, 4)
        elif kind == MEMBER_PTR_FULL:
            code = idc.add_struc_member(sid, mname, -1,
                                        ida_bytes.FF_DATA | ptr_type, -1, width)
        elif kind == MEMBER_PTR:
            # FF_0OFF: an offset member.  For such a member the ``typeid``
            # argument is the offset *base* (idc.py:4200), not a type - a base
            # of 0 means "the stored value is the target", which is what an
            # absolute REF_OFF32 offset is (refinfo_t::init() defaults base 0).
            # The idc API takes a bare reftype_t, so an RVA base cannot be
            # expressed here; the type API backend does that (see build_val_repr).
            code = idc.add_struc_member(
                sid, mname, -1,
                ida_bytes.FF_DATA | ida_bytes.FF_DWORD | ida_bytes.FF_0OFF,
                0, 4, -1, 0, ida_nalt.REF_OFF32)
        elif kind == MEMBER_STRLIT:
            try:
                code = idc.add_struc_member(sid, mname, -1,
                                            ida_bytes.FF_DATA | ida_bytes.FF_STRLIT,
                                            ida_nalt.STRTYPE_C, 0)
            except Exception:
                # a zero sized member is only cosmetic
                code = 0
        else:
            code = 0
        # "0 - ok, otherwise error code (one of typeinf.TERR_*)", idc.py:4225.
        # The answer was thrown away, and the members after a refused one are
        # appended after a hole: every offset from there on is wrong, while
        # get_struc_size() can still come out right (round 91).
        if code:
            refused.append((mname, code))

    if refused:
        member_name, code = refused[0]
        print("[PyClassInformer] Warning: the type {} was not created: IDA refused "
              "{} of its members (the first is {}, error {}), and every member after "
              "a refused one sits at the wrong offset.".format(
                  name, len(refused), member_name, code))
        # Leave nothing behind: a half-built structure has our name and another
        # layout, so the next run would find it and report a "conflict" with a
        # type it created itself.  Not guarded: the delete of the type we are
        # about to replace is not guarded either, and create_struct() reports a
        # backend that raises and tries the next one.
        idc.del_struc(sid)
        return None

    try:
        size = idc.get_struc_size(sid)
    except Exception:
        size = 0
    return sid, size


def _create_struct_typeinf(name, members, x64):
    """Create the structure with ida_typeinf only (works when idc's structure
    wrappers are missing, e.g. in some IDA 9.x/idllib configurations)."""
    if not hasattr(ida_typeinf, "udt_type_data_t"):
        return None

    tif = ida_typeinf.tinfo_t()
    udt = ida_typeinf.udt_type_data_t()
    if not tif.create_udt(udt, ida_typeinf.BTF_STRUCT):
        return None

    offsets, size = compute_layout(members, x64)
    sizes = _MEMBER_SIZE_X64 if x64 else _MEMBER_SIZE_X86
    for m in members:
        if m["kind"] == MEMBER_STRLIT:
            continue
        msize = sizes[m["kind"]]
        udm = ida_typeinf.udm_t()
        udm.name = m["name"]
        udm.offset = offsets[m["name"]] * 8
        udm.size = msize * 8
        udm.type = ida_typeinf.tinfo_t(ida_typeinf.BTF_INT32 if msize == 4
                                       else ida_typeinf.BTF_INT64)
        if not tif.add_udm(udm, ida_typeinf.ETF_MAY_DESTROY | ida_typeinf.ETF_FORCENAME):
            return None

    tid = ida_idaapi.BADADDR
    try:
        if terr_ok(tif.set_named_type(None, name, ida_typeinf.NTF_REPLACE)):
            tid = tif.get_tid()
    except TypeError:
        try:
            if terr_ok(tif.set_named_type(None, name)):
                tid = tif.get_tid()
        except Exception:
            tid = ida_idaapi.BADADDR
    except Exception:
        tid = ida_idaapi.BADADDR
    return tid, size


#: Names whose type was found in the database with a different layout, so it was
#: left alone (the note is printed once per database).
_KEPT_TYPES = set()


#: Which backend creates the RTTI structures.
#:
#: ``None`` (default) picks the backend the IDA documentation recommends: the
#: ``idc`` structure wrappers (``add_struc``/``add_struc_member``) up to
#: IDA 8.4, and ``tinfo_t.create_udt()``/``tinfo_t.add_udm()`` from IDA 9.0
#: on, because 9.0 removed ``ida_struct`` and the ``idc`` wrappers are only
#: compatibility shims there (see the "IDAPython porting guide for IDA 9").
#: Set it to True/False to force one backend (tests do that).
PREFER_LEGACY_STRUCT_API = None


def _type_exists(name):
    """Is any type (not only a struct) already defined under ``name``?"""
    if _tinfo_by_name(name) is not None:
        return True
    try:
        return getattr(ida_typeinf, "get_named_type_tid", lambda n: None)(name) \
            not in (None, ida_idaapi.BADADDR)
    except Exception:
        return False


def _existing_struct_matches(name, offsets, size):
    """Is the type ``name`` already defined with the layout we expect?"""
    tif = _tinfo_by_name(name)
    if tif is None or not tif.is_struct():
        return None
    try:
        if tif.get_size() != size:
            return None
        udt = ida_typeinf.udt_type_data_t()
        if not tif.get_udt_details(udt):
            return None
        existing = {}
        for udm in udt:
            existing[udm.name] = udm.offset // 8
    except Exception:
        return None
    for member_name, member_offset in offsets.items():
        if member_name not in existing or existing[member_name] != member_offset:
            return None
    try:
        return tif.get_tid()
    except Exception:
        return None


def create_struct(name, members, x64, prefer_legacy=None):
    """Create (or recreate) a RTTI structure and return a :class:`StructInfo`.

    The returned offsets always come from :func:`compute_layout`, so a failure
    to create the type in the database is not fatal for the RTTI parser.
    """
    if prefer_legacy is None:
        prefer_legacy = PREFER_LEGACY_STRUCT_API
    if prefer_legacy is None:
        prefer_legacy = not IS_IDA_9_OR_LATER

    offsets, size = compute_layout(members, x64)

    info = StructInfo(name, size, offsets)

    # reuse a compatible type that is already there (a previous run, or a type
    # the user created).  This keeps the database stable across runs.
    tid = _existing_struct_matches(name, offsets, size)
    if tid is not None and tid != ida_idaapi.BADADDR:
        info.tid = tid
        info.applied = True
        info.backend = "existing"
        apply_member_types(info, members, x64)
        return info

    # A type with our name but another layout is already defined: it comes from
    # a PDB (the RTTI structures are part of the debug information) or from the
    # user.  Overwriting it would be rude -- the bytes that were typed with it
    # would show the wrong members, and the type the user sees would silently
    # change.  PyClassInformer does not need it: the offsets come from the spec,
    # so parsing works anyway, the RTTI bytes simply keep their current type.
    if _type_exists(name):
        info.backend = "conflict"
        info.applied = False
        if name not in _KEPT_TYPES:
            _KEPT_TYPES.add(name)
            print("[PyClassInformer] Note: the type {} is already defined in this "
                  "database with a different layout (it may come from a PDB), so it "
                  "was left unchanged. PyClassInformer parses with its own offsets and "
                  "does not type the RTTI structures.".format(name))
        return info

    backends = []
    if prefer_legacy:
        backends = [_create_struct_legacy, _create_struct_typeinf]
    else:
        backends = [_create_struct_typeinf, _create_struct_legacy]

    for creator in backends:
        try:
            result = creator(name, members, x64)
        except Exception as e:
            print("[PyClassInformer] Warning: creating the type %s failed (%s)." % (name, e))
            result = None
        if not result:
            continue
        tid, db_size = result
        if tid == ida_idaapi.BADADDR or tid is None:
            continue
        if db_size and db_size != size:
            # The database layout must not influence parsing, but a mismatch
            # means that this backend did not create what we asked for - try
            # the next one.
            print("[PyClassInformer] Note: %s was created with size %d instead of %d."
                  % (name, db_size, size))
            continue
        info.tid = tid
        info.applied = True
        info.backend = "legacy" if creator is _create_struct_legacy else "typeinf"
        break

    # Give pointer members a proper pointer type.  Purely cosmetic, so all
    # failures are ignored.
    apply_member_types(info, members, x64)
    return info


def apply_member_types(info, members, x64):
    """Fix up the member types of a structure (pointers, offsets).

    This is a cosmetic step: PyClassInformer computes the byte offsets of the
    members in Python, so a failure here only affects how the structure is
    rendered in the listing.  The answer is the one ``_save_tinfo()`` gave --
    ``False`` when the members were set on the type but IDA refused to keep
    them -- so that a caller *can* tell a kept fix-up from a lost one; every
    caller in this package ignores it, because no offset, name or report
    depends on it (round 195: the function used to answer ``True`` whatever
    the save said, so the one thing it promised was the one thing it did not
    check).

    Call it again after all RTTI structures have been created; the structures
    reference each other (COL -> CHD -> BCA -> BCD -> TD), so forward
    references can only be resolved in a second pass.
    """
    if info is None or not members:
        return False
    tif = _tinfo_by_name(info.name)
    if tif is None:
        return False

    for m in members:
        if m["kind"] not in (MEMBER_PTR, MEMBER_PTR_FULL):
            continue
        _set_member_type(tif, m["name"], m.get("target"), x64,
                         array=m.get("array", False),
                         full_ptr=(m["kind"] == MEMBER_PTR_FULL))
    return _save_tinfo(tif, info.name)


#: ea -> (size, tid) of the structures that were already applied
_APPLIED = {}

#: ea -> (structure name, why) of the structures the database did not take.
#: A later call at the same address that succeeds takes the entry away again:
#: the parser re-applies the structures once the whole set exists, and that
#: second attempt is the one that usually works.
_UNTYPED = {}


def reset_cache():
    """Forget which structures were applied.

    Called from ``rtti_parser.prepare()``, once per parse and not once per
    database (round 137 corrected this docstring, which said "for every new
    database": a database can be parsed more than once in one session, and each
    parse starts from nothing).
    """
    _APPLIED.clear()
    _KEPT_TYPES.clear()
    _UNTYPED.clear()


def untyped_structures():
    """The RTTI structures the database did not take, with the reason.

    ``[(ea, name, why)]``, ordered by address.  Empty when every assignment
    went through.  The caller says one line about it per run (round 102).
    """
    return [(ea,) + _UNTYPED[ea] for ea in sorted(_UNTYPED)]


def apply_struct(ea, size, info, force=False):
    """Apply the structure ``info`` to the bytes at ``ea``; ``bool``, and the why.

    ``size`` may be larger than the declared structure size (used for
    RTTITypeDescriptor, whose name follows the fixed part).

    Three calls stand in a row here, and every one of them answers a ``bool``
    the plugin used to throw away (round 102):

    * ``del_items(ea, DELIT_SIMPLE, size)`` is "``\\return`` true on successful
      operation, otherwise false" (bytes.hpp:811; the declaration is :813).  It
      is best-effort: it is there to un-define whatever the database had at the
      address, and ``DELIT_SIMPLE`` keeps the names IDA itself puts on the RTTI
      structures (``??_R0?AVFoo@@``), which must not be deleted;
    * ``create_struct(ea, size, tid)`` is ``create_data()`` with ``FF_STRUCT``
      (bytes.hpp:1678), "``\\return`` success" (:1612), and it has a fourth
      parameter named ``force`` that does *not* force anything: it is
      ``calc_dflags(FF_STRUCT, force)``, and ``calc_dflags`` is
      ``f | (force ? FF_COMM : 0)`` (:1621), ``FF_COMM`` being "Has comment?"
      (:879) -- so the only thing ``force`` sets is that bit.  Nothing here
      passes it;
    * ``apply_tinfo(ea, tif, TINFO_DEFINITE)`` "sets the type and tries to
      convert the item at the specified address to conform the type"
      (typeinf.hpp:2788-2793, declaration :2795), which is the fallback for a
      database where the data-side call refuses.

    When all three fail the bytes stay untyped, and that is written down in
    ``_UNTYPED`` with the answer each call gave, so that ``run()`` can say one
    line about it instead of the run looking complete.
    """
    if not info or not info.applied or size <= 0:
        return False
    if not force and _APPLIED.get(ea) == (size, info.tid):
        # already done: applying a type twice is expensive and pointless
        return True
    said = []
    try:
        # DELIT_SIMPLE keeps the names and comments: IDA puts its own names on
        # the RTTI structures (e.g. "??_R0?AVFoo@@") and we must not delete them
        if not ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size):
            said.append("del_items() answered False")
    except Exception as e:
        said.append("del_items() raised {}: {}".format(type(e).__name__, e))
    try:
        if ida_bytes.create_struct(ea, size, info.tid):
            _APPLIED[ea] = (size, info.tid)
            _UNTYPED.pop(ea, None)
            return True
        said.append("create_struct() answered False")
    except Exception as e:
        said.append("create_struct() raised {}: {}".format(type(e).__name__, e))
    # ida_bytes.create_struct() is create_data(FF_STRUCT, length, tid) in the
    # SDK (bytes.hpp:1678), so it can only fail on the data side (an existing
    # item, a size that does not fit).  When it does, apply the type through the
    # type API, which converts the items itself.
    try:
        tif = ida_typeinf.tinfo_t()
        if not tif.get_type_by_tid(info.tid):
            said.append("get_type_by_tid() answered False")
        elif ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE):
            _APPLIED[ea] = (size, info.tid)
            _UNTYPED.pop(ea, None)
            return True
        else:
            said.append("apply_tinfo() answered False")
    except Exception as e:
        said.append("apply_tinfo() raised {}: {}".format(type(e).__name__, e))
    _UNTYPED[ea] = (getattr(info, "name", "?"), "; ".join(said))
    return False


def get_struct_tid(name):
    """Return the type/struct id of ``name`` or BADADDR."""
    try:
        tid = ida_typeinf.get_named_type_tid(name)
        if tid is not None and tid != ida_idaapi.BADADDR:
            return tid
    except Exception:
        pass
    try:
        tid = idc.get_struc_id(name)
        if tid != ida_idaapi.BADADDR:
            return tid
    except Exception:
        pass
    tif = _tinfo_by_name(name)
    if tif is not None:
        try:
            return tif.get_tid()
        except Exception:
            pass
    return ida_idaapi.BADADDR


# --------------------------------------------------------------------------
# the name IDA made
# --------------------------------------------------------------------------
# These two live at the end of the file rather than beside ``name_kind()``
# because every other module's prose cites this one by line number: a block
# inserted in the middle moves twenty citations and the branch table's keys,
# and a round should move behaviour, not the line numbers of sentences it did
# not write (round 266).
#: The prefixes IDA puts on a name it invented, for a function.
#:
#: ``has_dummy_name()`` is "dummy (auto-generated, **with special prefix**) name"
#: (bytes.hpp:927), and these are the prefixes of that sentence a function can
#: carry: ``sub_140001000`` for a body nobody has named, ``nullsub_3`` for an
#: empty one, ``unknown_libname_7`` for a library name IDA could not resolve,
#: ``thunk_1400010a0`` for a body that only jumps, and the ``j_`` form of three
#: of them for the jump IDA made a function of.
AUTO_NAME_PREFIXES = ("sub_", "nullsub_", "unknown_libname_", "thunk_",
                      "j_sub_", "j_nullsub_", "j_unknown_libname_")


def is_auto_name(name):
    """Does this name *look* like one IDA generated?  A fallback, not the rule.

    The answer is wrong in both directions, which is why :func:`name_kind` is
    asked first: an analyst's ``sub_parse_header`` reads exactly like IDA's
    ``sub_140001000``, and a name IDA generated with no prefix at all carries
    none of these (bytes.hpp:933, "auto-generated (no special prefix)").
    ``name_kind()`` answers ``None`` only when this IDA cannot be asked -- the
    three predicates or ``get_full_flags()`` are missing -- and then this is the
    best answer there is.

    It is **one** list, in this module beside the question it stands in for,
    because two copies of it had come to disagree (round 266): the classifier's
    fallback held three prefixes and the port's seven, so on a database that
    cannot be asked a vfunc named ``thunk_140001020`` or ``j_sub_401000`` was
    left unrenamed by the classifier and counted as IDA's own by the port, and a
    name somebody wrote, ``unknown_thing``, was renamed because ``unknown_`` is
    wider than ``unknown_libname_``.
    """
    return bool(name) and name.startswith(AUTO_NAME_PREFIXES)
