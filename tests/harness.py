"""Shared helpers for the offline PyClassInformer tests."""

import io
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# mock ida_* modules must win over everything else
MOCK_DIR = os.path.join(HERE, "mock_ida")
for path in (MOCK_DIR, HERE, ROOT):
    if path not in sys.path:
        sys.path.insert(0, path)


#: the directory the two files of the *machine* are written to in a test run
_SCRATCH = {"dir": None}


def scratch_dir():
    """A folder for the files the plugin would keep next to itself.

    ``pci_config.PATH`` (the answers of the dialog, round 124) and
    ``pci_config.EXPORT_PATH`` (the folder of the last export, round 125) are
    files of the machine, not of the checkout: a test that exported a report
    used to write one into ``pyclassinformer/``.
    """
    if _SCRATCH["dir"] is None:
        _SCRATCH["dir"] = tempfile.mkdtemp(prefix="pci_scratch_")
    return _SCRATCH["dir"]


def redirect_state_files():
    """Point both files at the scratch folder, and empty them."""
    import pyclassinformer.pci_config as pci_config
    folder = scratch_dir()
    pci_config.PATH = os.path.join(folder, "pci_options.json")
    pci_config.EXPORT_PATH = os.path.join(folder, "pci_export.json")
    pci_config._WARNED.clear()         # a warning said once per session
    for path in (pci_config.PATH, pci_config.EXPORT_PATH):
        try:
            os.remove(path)
        except OSError:
            pass                       # there was nothing there: the normal case


#: every module of the package, so that a reset can load all of them (see
#: :func:`reset_modules`)
PACKAGE_MODULES = tuple(sorted(
    name[:-3] for name in os.listdir(os.path.join(ROOT, "pyclassinformer"))
    if name.endswith(".py")))

#: The module-level records a reset does *not* empty, and the reason each one
#: is not a thing a test can be left depending on.  :func:`reset_modules` is a
#: hand-written list of every piece of state of the model and the package, so a
#: record added tomorrow is silently not reset -- the suite then passes or fails
#: by the order it runs in, and nobody sees it.  ``TestTheResetForgetsEverything``
#: (``tests/test_the_tests.py``) walks the model and the package and requires
#: every record to be reset, or to be here with a reason; the records below are
#: the mock's *log* of what the code asked IDA, which the code under test never
#: reads -- the test that asserts on one empties it first, and the same test
#: checks that claim against the source (round 188).
KEPT = {
    "REFUSED_COMMENTS": "a log of the comments ida_bytes refused: the code never reads it, and the test that asserts it empties it first.",
    "LOADED": "a log of what ida_idaapi.require() was given: nothing in the package reads it, and it only records a load that happened.",
    "TOOLBARS": "IDA's toolbar entries as the mock holds them: only a test reads the dict, and it empties what it looks at first.",
    "UPDATED_ICONS": "a log of update_action_icon() calls: the code never reads it, and each test that asserts on it empties it first.",
    "ASKED_FILES": "a log of the file dialogs the code opened: the answer it got is what the code uses, and the test empties the log.",
    "FILE_ANSWER": "the answer the next file dialog gives: the test sets it before asking, so a value left behind cannot be read.",
    "_RAW_SIZES": "the table ida_typeinf maps the raw type codes with: a constant of the model, written once and never changed.",
    "STRUCTS": "the structures of the database: structstore.reset() empties it with the other two, from reset_modules().",
    "_BY_TID": "the tid-to-structure map of structstore: emptied by structstore.reset(), from reset_modules().",
    "_NEXT_TID": "the next tid structstore hands out: put back by structstore.reset(), from reset_modules().",
}


def reset_modules():
    """Forget the state that IDAPython would keep between databases."""
    #: Load every module of the package first.  The modules load each other
    #: with ``ida_idaapi.require()`` (``msvc_rtti.py:25-28``), and ``require()``
    #: *reloads* what it is given -- "if it does exist, 'reload()'s it"
    #: (py_idaapi.py:60) -- which re-creates the classes of the module.  A test
    #: that replaces a class attribute before that first import has happened
    #: replaces an object the code under test no longer uses: the replacement
    #: is silently ignored and the test passes only because the file order
    #: happened to import the module first.  Loading them here means the
    #: imports a test makes are no-ops, so what a test replaces is what runs
    #: (round 188, found by running the suite shuffled).
    import importlib
    for _name in PACKAGE_MODULES:
        importlib.import_module("pyclassinformer." + _name)

    import structstore
    import image

    structstore.reset()
    image.IMAGE = image.Image()

    import pyclassinformer.pci_utils as pci_utils
    import pyclassinformer.msvc_rtti as msvc_rtti
    import pyclassinformer.lib_classes_checker as libchk
    import pyclassinformer.pci_report as pci_report
    import ida_kernwin

    import pyclassinformer.pci_chooser as pci_chooser

    redirect_state_files()
    pci_report.LAST_RESULT["result"] = None
    pci_report.LAST_RESULT["time"] = None
    pci_report.LAST_RESULT["database"] = None
    pci_chooser.CURRENT["chooser"] = None
    del ida_kernwin.CHOSERS[:]
    del ida_kernwin.Choose.REFRESHED[:]
    del ida_kernwin.Form.EXECUTED[:]
    del ida_kernwin.Form.FREED[:]
    del ida_kernwin.Form.DISABLED[:]
    ida_kernwin.Form.MOCK_EXECUTE_RESULT = 0
    ida_kernwin.CHOOSER_ROWS.clear()
    del ida_kernwin.MENU_ATTACHMENTS[:]
    del ida_kernwin.TOOLBAR_ATTACHMENTS[:]
    del ida_kernwin.POPUP_ATTACHMENTS[:]
    del ida_kernwin.ASKED[:]
    ida_kernwin.ASK_YN_ANSWER["value"] = 1
    del ida_kernwin.MESSAGES[:]
    ida_kernwin.MENUS.clear()              # a menu a plugin made goes with it
    ida_kernwin.TIMERS.clear()             # no timer outlives a database
    ida_kernwin.HEADLESS[0] = False
    del ida_kernwin.DOCK_CALLS[:]

    import ida_dirtree
    ida_dirtree.STD_TREES.clear()      # the function/name dirtrees are per database

    import idc
    if hasattr(idc, "JUMPED"):
        del idc.JUMPED[:]
    ida_kernwin.REFUSED_JUMPS.clear()      # the addresses jumpto() says False for
    idc.REFUSED_MEMBERS.clear()            # the struct members add_struc_member() refuses
    del ida_kernwin.JUMP_CALLS[:]
    #: the last JSON this plugin wrote or read: the import dialog offers its name
    import pyclassinformer.pci_report as pci_report
    pci_report.LAST_PATH.update({"path": "", "time": None})
    #: "the cursor did not move" is said once per database and for the whole
    #: plugin (one record since round 194), so a reset forgets it
    import pyclassinformer.ida_compat as ida_compat
    import pyclassinformer.mc_tree as mc_tree
    import pyclassinformer.dirtree_utils as dirtree_utils
    import ida_loader
    ida_compat.JUMP_SAID.clear()
    pci_chooser._POPUP_WARNED.clear()
    mc_tree._TREE_SAID.clear()
    dirtree_utils._MKDIR_SAID.clear()
    import pyclassinformer.get_func_colors as get_func_colors
    import pyclassinformer.pci_port as pci_port
    pci_port._IDENT_SAID.clear()
    get_func_colors._CHOOSER_REFUSED.clear()
    ida_loader.IDB_PATH = "/tmp/pyclassinformer-test.i64"

    #: ``pro.h:36`` exports the SDK macro from ``ida_pro``, and a real
    #: ``ida_idaapi`` has no such attribute; the Qt tests write one there as a
    #: decoy, and a reset takes it away (round 141)
    import ida_idaapi
    if hasattr(ida_idaapi, "IDA_SDK_VERSION"):
        del ida_idaapi.IDA_SDK_VERSION

    ida_compat.PREFER_LEGACY_STRUCT_API = None   # automatic (per IDA version)
    #: ``_APPLIED``, ``_KEPT_TYPES`` and ``_UNTYPED``: the caches ``prepare()``
    #: empties at the start of every parse.  A reset is a new database, and none
    #: of the three outlives one (round 188 -- the walk in
    #: ``tests/test_the_tests.py`` found them by name)
    ida_compat.reset_cache()
    msvc_rtti._TD_CACHE.clear()          # ea -> type descriptor, per parse
    del msvc_rtti._CANCELLED_SAID[:]     # "the analysis did not finish": once
    #: the filter and the "said once" records of the two action modules: like
    #: the entries themselves, they belong to the session, and a reset starts
    #: a new one (round 188)
    pci_chooser.HIDE_LIBRARY["on"] = False
    pci_chooser._FILTER_FAILED["said"] = False
    pci_chooser._REGISTER_FAILED.clear()
    pci_port._REGISTER_FAILED.clear()
    #: the mock keeps its ACTIONS across a reset (in IDA they belong to the
    #: session, not to a database), so the names this session registered stay
    #: too -- they are the same thing.  The *attachments* are dropped by the
    #: reset above, so the record of those goes with them.
    ida_compat._registry()["attaches"].clear()
    pci_utils.utils._instances.clear()
    libchk._checker = None

    for struc in (msvc_rtti.RTTITypeDescriptor, msvc_rtti.RTTIClassHierarchyDescriptor,
                  msvc_rtti.RTTIBaseClassDescriptor, msvc_rtti.RTTIBaseClassArray,
                  msvc_rtti.RTTICompleteObjectLocator):
        struc.info = None
        struc.tid = image.BADADDR
        struc.size = 0
        struc.offsets = {}
        struc._registered_key = None


def tick_timers(times=1):
    """Run the registered timer callbacks, the way IDA's main loop does.

    Not part of the model: ``register_timer()`` and ``unregister_timer()`` are
    the SDK's (kernwin.hpp:5575-5603) and are modelled there, while *when* a
    callback runs is IDA's main loop, which a test drives from here.  A callback
    that answers -1 (or anything that is not a non-negative integer, which
    IDAPython turns into -1: pywraps/py_kernwin.hpp:51-65) has its timer
    dropped, exactly as IDA does.  An exception is not caught here: IDAPython
    catches it, prints "Exception in timer callback. This timer will be
    unregistered." and drops the timer (pywraps/py_kernwin.hpp:52-57) -- the
    code under test is what has to keep that from happening.
    """
    import ida_kernwin
    answers = []
    for _round in range(times):
        for timer in list(ida_kernwin.TIMERS):
            answer = timer.callback()
            if not isinstance(answer, int) or answer < 0:
                ida_kernwin.TIMERS.pop(timer, None)
                answers.append(-1)
            else:
                ida_kernwin.TIMERS[timer] = answer
                answers.append(answer)
    return answers


def pin_modules():
    """Stop ``ida_idaapi.require()`` from reloading; returns the undo.

    In IDA ``require()`` reloads the module it is given -- "if it does exist,
    'reload()'s it" (py_idaapi.py:60) -- which re-defines the very functions a
    test replaced, and the reload happens *inside* the code under test (the
    plugin calls ``require("pyclassinformer.pyclassinformer")`` when the menu
    entry runs).  A test that doubles a module the plugin reloads pins them
    first, and says so here.
    """
    import ida_idaapi
    saved = ida_idaapi.require

    def pin(modulename, package=None):
        import importlib
        mod = importlib.import_module(modulename, package)
        top = modulename.split(".")[0]
        sys._getframe(1).f_globals[top] = sys.modules[top]
        return mod

    ida_idaapi.require = pin
    return lambda: setattr(ida_idaapi, "require", saved)


def build(classes, x64=True, extra_setup=None, use=True, input_file=None,
          name_functions=True, thumb=False, procname="metapc"):
    """Build a synthetic image and make it the active database."""
    import fakepe

    reset_modules()
    img = fakepe.RTTIImage(x64=x64,
                           input_file=input_file or "C:/samples/test_%s.exe" % ("x64" if x64 else "x86"))
    img.name_functions = name_functions
    img.thumb = thumb
    img.procname = procname
    expected = img.build(classes)
    if extra_setup is not None:
        extra_setup(img)
    if use:
        img.use()
    return img, expected


def parse(img, alldata=True, force_typeinf=False, config=None):
    """Run the RTTI parser on the active image."""
    import pyclassinformer.ida_compat as ida_compat
    import pyclassinformer.msvc_rtti as msvc_rtti

    # force_typeinf=False keeps the automatic choice for the running version
    ida_compat.PREFER_LEGACY_STRUCT_API = None if not force_typeinf else False
    if img is not None:
        img.use()
    return msvc_rtti.rtti_parser.run(alldata=alldata, config=config)


def define_class_type(name, bases=()):
    """Define the local type ``name`` with the base classes ``bases``.

    IDA keeps inheritance as members of a UDT (``udm_t.is_baseclass()``), so this
    is what ``get_udt_details()`` returns for a type a PDB brought in.  A base is
    either a name or ``(name, offset)``; the offset is the subobject offset.
    """
    import ida_typeinf

    def named(struct_name):
        tif = ida_typeinf.tinfo_t()
        if tif.get_named_type(None, struct_name):
            return tif
        return None

    def new_struct(struct_name):
        tif = named(struct_name)
        if tif is not None:
            return tif
        tif = ida_typeinf.tinfo_t()
        tif.create_udt(ida_typeinf.udt_type_data_t(), ida_typeinf.BTF_STRUCT)
        tif.set_named_type(None, struct_name, ida_typeinf.NTF_REPLACE)
        return named(struct_name)

    tif = new_struct(name)
    for item in bases:
        base, offset = item if isinstance(item, tuple) else (item, 0)
        base_tif = new_struct(base)
        udm = ida_typeinf.udm_t()
        udm.name = ""                       # a base class member has no name
        udm.offset = offset * 8             # IDA counts in bits
        udm.size = base_tif.get_size() * 8
        udm.type = base_tif
        udm.baseclass = True
        tif.add_udm(udm)
    tif.set_named_type(None, name, ida_typeinf.NTF_REPLACE)
    return tif


def capture_stdout(func, *args, **kwargs):
    """Run ``func`` and return (result, output)."""
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        result = func(*args, **kwargs)
    finally:
        sys.stdout = old
    return result, buf.getvalue()


def quiet(func, *args, **kwargs):
    return capture_stdout(func, *args, **kwargs)[0]


SI_CLASSES = [
    {"name": "Animal", "bases": [], "vftables": [
        {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
    {"name": "Dog", "bases": ["Animal"], "vftables": [
        {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]},
]

MI_CLASSES = [
    {"name": "Base1", "bases": [], "vftables": [{"offset": 0, "methods": ["Base1::a"]}]},
    {"name": "Base2", "bases": [], "vftables": [{"offset": 0, "methods": ["Base2::b"]}]},
    {"name": "Derived", "bases": ["Base1", "Base2"], "chd_flags": 1, "vftables": [
        {"offset": 0, "methods": ["Derived::a1", "Derived::x"]},
        {"offset": 8, "methods": ["Derived::b1"]}]},
]

#: A hierarchy three deep: ``C : B : A``, one vftable each.  The base class
#: array of ``C`` is ``[C, B, A]`` with ``numContainedBases`` 2, 1 and 0, which
#: is the shape MSVC writes and the shape the builder could not describe until
#: round 274 (it wrote 2, 0, 0 -- as if ``A`` were a second direct base of ``C``
#: -- and put ``A`` at offset 8 of a single inheritance object).
CHAIN_CLASSES = [
    {"name": "A", "bases": [], "vftables": [{"offset": 0, "methods": ["A::a"]}]},
    {"name": "B", "bases": ["A"], "vftables": [{"offset": 0, "methods": ["B::a", "B::b"]}]},
    {"name": "C", "bases": ["B"], "vftables": [{"offset": 0, "methods": ["C::b", "C::c"]}]},
]

#: Virtual bases, as MSVC lays them out on x64.  A virtual base has no offset
#: of its own in the base class array -- ``mdisp`` stays 0 -- and its entry
#: carries the vbtable hop instead (``pdisp`` 8, the vbptr of the object, and
#: ``vdisp``, the slot: 0 for the first virtual base, 4 for the second).  MSVC
#: lays the virtual bases out at the end of the object in the order the array
#: lists them, so each one also has a vftable of its own, after the ones of the
#: non-virtual subobjects: ``D`` has theirs at +0x10 and +0x18, ``M`` at +0x18
#: with its plain base ``B1`` at +0x10.  ``E`` derives from ``D`` with no
#: virtual base of its own, so the hop sits at the end of its chain.
VI_CLASSES = [
    {"name": "V1", "bases": [], "vftables": [{"offset": 0, "methods": ["V1::a", "V1::b"]}]},
    {"name": "V2", "bases": [], "vftables": [{"offset": 0, "methods": ["V2::c", "V2::d"]}]},
    {"name": "D", "bases": [("V1", 0, 8, 0), ("V2", 0, 8, 4)], "chd_flags": 0x02,
     "vftables": [
         {"offset": 0, "methods": ["D::a", "D::d"]},
         {"offset": 16, "methods": ["D::b"]},
         {"offset": 24, "methods": ["D::c"]}]},
    {"name": "E", "bases": ["D"], "chd_flags": 0x02, "vftables": [
        {"offset": 0, "methods": ["E::a", "E::d"]},
        {"offset": 16, "methods": ["E::b"]},
        {"offset": 24, "methods": ["E::c"]}]},
    {"name": "B1", "bases": [], "vftables": [{"offset": 0, "methods": ["B1::a"]}]},
    {"name": "M", "bases": [("B1", 16, -1, 0), ("V1", 0, 8, 0)], "chd_flags": 0x02,
     "vftables": [
         {"offset": 0, "methods": ["M::a", "M::m"]},
         {"offset": 16, "methods": ["M::b"]},
         {"offset": 24, "methods": ["M::c"]}]},
]

#: One base class reachable twice: ``D : L, R`` where both ``L`` and ``R``
#: derive from ``Top`` (a diamond of non-virtual inheritance).  ``Top`` appears
#: twice in the base class array of ``D`` -- at the offsets of its two
#: subobjects -- and ``D`` has a vftable per subobject, at 0 (``L``) and 8
#: (``R``).
DIAMOND_CLASSES = [
    {"name": "Top", "bases": [], "vftables": [{"offset": 0, "methods": ["Top::top"]}]},
    {"name": "L", "bases": ["Top"], "vftables": [{"offset": 0, "methods": ["L::top", "L::left"]}]},
    {"name": "R", "bases": ["Top"], "vftables": [{"offset": 0, "methods": ["R::top", "R::right"]}]},
    {"name": "D", "bases": ["L", "R"], "chd_flags": 0x05, "vftables": [
        {"offset": 0, "methods": ["D::top", "D::left"]},
        {"offset": 8, "methods": ["D::right"]}]},
]

#: A base class *inside* a virtual base: ``V2 : P``, and ``D : virtual V1,
#: virtual V2``.  The array of ``D`` lists ``V2`` with ``pdisp`` 8 and ``vdisp``
#: 4 as before, and ``P`` -- a plain entry, reached through ``V2`` -- at
#: ``+0x18``, which is where ``V2``'s subobject sits: a virtual base's own
#: entry never says (``mdisp`` stays 0), so the dictionary states it as the
#: fifth item of the tuple, and the builder cannot write this shape without it
#: (round 276).  ``D`` has the vftable of ``P``'s subobject at ``+0x18``, which
#: is ``V2``'s vftable -- the two classes share it, as MSVC does for a virtual
#: base that is not the most-derived class of its own subobject.
VI_INNER_CLASSES = [
    {"name": "P", "bases": [], "vftables": [{"offset": 0, "methods": ["P::p"]}]},
    {"name": "V1", "bases": [], "vftables": [{"offset": 0, "methods": ["V1::v1"]}]},
    {"name": "V2", "bases": ["P"], "vftables": [
        {"offset": 0, "methods": ["V2::p", "V2::v2"]}]},
    {"name": "D", "bases": [("V1", 0, 8, 0, 16), ("V2", 0, 8, 4, 24)],
     "chd_flags": 0x02, "vftables": [
         {"offset": 0, "methods": ["D::d"]},
         {"offset": 16, "methods": ["D::v1"]},
         {"offset": 24, "methods": ["D::v2"]}]},
]

#: A virtual base with **two** vftables of its own: ``V2 : A, B`` inside
#: ``D : virtual V1, virtual V2``.  ``V2``'s subobject starts at ``+0x18`` and
#: holds ``A``'s vftable there and ``B``'s at ``+0x20``, so the object has four
#: vftables and the array has two hops -- one hop per virtual base, but no
#: longer one *vftable* per hop.  Round 277: the two hops took the last two
#: vftables (``+0x18`` for ``V1``, ``+0x20`` for ``V2``), which left ``V1``'s own
#: row empty and gave ``B``'s row to ``V2``.
VI_MULTI_CLASSES = [
    {"name": "A", "bases": [], "vftables": [{"offset": 0, "methods": ["A::a"]}]},
    {"name": "B", "bases": [], "vftables": [{"offset": 0, "methods": ["B::b"]}]},
    {"name": "V1", "bases": [], "vftables": [{"offset": 0, "methods": ["V1::v1"]}]},
    {"name": "V2", "bases": ["A", "B"], "vftables": [
        {"offset": 0, "methods": ["V2::a", "V2::v2"]},
        {"offset": 8, "methods": ["V2::b"]}]},
    {"name": "D", "bases": [("V1", 0, 8, 0, 16), ("V2", 0, 8, 4, 24)],
     "chd_flags": 0x02, "vftables": [
         {"offset": 0, "methods": ["D::d"]},
         {"offset": 16, "methods": ["D::v1"]},
         {"offset": 24, "methods": ["D::a"]},
         {"offset": 32, "methods": ["D::b"]}]},
]

#: A virtual base whose **subobject starts with a base that has no vftable**:
#: ``V2 : A, B`` where ``A`` declares nothing at all, inside ``D : virtual V2``.
#: ``A`` sits where ``V2``'s subobject starts (``+0x10``) and has no vftable, so
#: the only vftable of the subobject is ``B``'s at ``+0x18`` -- and ``V2`` has
#: none of its own.  Round 278: the table of the hops gave that vftable to
#: ``V2``, because the hop took the first vftable its contents *claimed* instead
#: of asking whether its subobject starts with one, so the row read ``V2`` with
#: the hierarchy of both bases and ``V2: A, B`` beside it.
VI_EMPTY_BASE_CLASSES = [
    {"name": "A", "bases": [], "vftables": []},
    {"name": "B", "bases": [], "vftables": [{"offset": 0, "methods": ["B::b"]}]},
    {"name": "V2", "bases": ["A", "B"], "vftables": [
        {"offset": 8, "methods": ["V2::b"]}]},
    {"name": "D", "bases": [("V2", 0, 8, 0, 16)], "chd_flags": 0x02, "vftables": [
        {"offset": 0, "methods": ["D::d"]},
        {"offset": 24, "methods": ["D::b"]}]},
]

#: A virtual base **inside** a virtual base: ``V2 : virtual W`` in
#: ``D : virtual V2``.  ``V2``'s subobject starts at ``+0x10`` and holds its own
#: vftable there, its vbtable at ``+0x18`` and ``W`` at ``+0x20``, so the object
#: has three vftables and the array has two hops -- one for ``V2``, one for ``W``
#: -- and the single path ``[D, V2, W]`` crosses both of them.  Round 279: the
#: parser asked only the *deepest* hop of a path where its vftable was, so
#: ``V2``'s row kept no path at all, was filed under ``D`` and the parser warned
#: that it was dispatching paths it could not place.
#: A class that declares **no virtual method of its own**, so the only vftable
#: it has is the one its virtual base's subobject starts with: ``struct V {
#: virtual void v(); }; struct D : virtual V { };`` puts ``D``'s vbtable at 0 and
#: ``V`` at ``+8``, and ``D``'s single vftable -- at ``+8`` -- is for ``V``'s
#: subobject.  ``M : D`` is the same object one level down (both classes declare
#: nothing).  Round 280: the parser read that vftable as the class's own, looked
#: for an entry that states ``+8``, found none -- a virtual base never states its
#: offset -- and left the row with no path at all.
#: A class that declares no virtual method of its own and has **two** virtual
#: bases that do: ``struct V1 { virtual void v1(); }; struct V2 { virtual void
#: v2(); }; struct D : virtual V1, virtual V2 { };``.  ``D``'s object starts
#: with the vbtable, ``V1``'s subobject -- its vftable -- at ``+0x8`` and
#: ``V2``'s at ``+0x10``, so the class has **no vftable at 0**: the two it has
#: are the two hops'.  Round 281: the rule that a class's own vftable carries
#: every path of the class read the *lowest* vftable as the class's own, so
#: ``V1``'s row carried V2's path as well and read ``V1: V2`` in the list's
#: ``Hierarchy`` cell.
#: A **plain** base that has a virtual base of its own: ``struct W { virtual
#: void w(); }; struct B1 { virtual void b1(); }; struct B2 : virtual W {
#: virtual void b2(); }; struct D : B1, B2 { };``.  ``B2``'s subobject sits at
#: ``+0x10`` and holds its own vftable there -- the array states that offset
#: (``mdisp`` 16) -- while ``W`` sits at ``+0x20``.  Round 282: only the *leaf*
#: of a path was asked for its offset, so the row at ``+0x10`` kept no path at
#: all and was named ``D`` with an empty hierarchy.  The mock repeats the
#: vbptr displacement ``B2`` states for itself (``pdisp`` 8, that is ``B2``'s
#: own vbptr); a real ``D`` reaches ``W`` through the vbptr at ``+0x18``, and
#: the parser reads ``pdisp`` only as "this base is reached through a
#: vbtable".
MI_VIRTUAL_BASE_CLASSES = [
    {"name": "W", "bases": [], "vftables": [{"offset": 0, "methods": ["W::w"]}]},
    {"name": "B1", "bases": [], "vftables": [{"offset": 0, "methods": ["B1::b1"]}]},
    {"name": "B2", "bases": [("W", 16, 8, 0, 16)], "chd_flags": 0x02,
     "vftables": [{"offset": 0, "methods": ["B2::b2"]},
                  {"offset": 16, "methods": ["B2::w"]}]},
    {"name": "D", "bases": [("B1", 0, -1, 0), ("B2", 16, -1, 0)], "chd_flags": 0x02,
     "vftables": [{"offset": 0, "methods": ["D::b1"]},
                  {"offset": 16, "methods": ["D::b2"]},
                  {"offset": 32, "methods": ["D::w"]}]},
]

#: A class **with a virtual base and plain ones at once**: ``struct V { virtual
#: void v(); }; struct B1 { virtual void b1(); }; struct B2 { virtual void
#: b2(); }; struct D : virtual V, B1, B2 { };``.  The virtual base is declared
#: first, so it goes to the end of the object -- ``B1``'s subobject takes the
#: primary vftable at 0, ``B2``'s its own at ``+0x8`` and ``V``'s at ``+0x10``
#: -- while its entry of the array comes first, a hop (``mdisp`` 16, ``pdisp``
#: 8).  Round 283: a path that crosses no hop was answered with the offset its
#: own subobject sits at, and that answer came *before* the rule that the
#: vftable at 0 is the complete object's, so ``B2`` was missing from the
#: class's own row -- ``D: V, B1`` in the list's ``Hierarchy`` cell -- and its
#: path was on the row at ``+0x8`` only.
VI_AND_PLAIN_CLASSES = [
    {"name": "V", "bases": [], "vftables": [{"offset": 0, "methods": ["V::v"]}]},
    {"name": "B1", "bases": [], "vftables": [{"offset": 0, "methods": ["B1::b1"]}]},
    {"name": "B2", "bases": [], "vftables": [{"offset": 0, "methods": ["B2::b2"]}]},
    {"name": "D", "bases": [("V", 16, 8, 0), ("B1", 0, -1, 0), ("B2", 8, -1, 0)],
     "chd_flags": 0x02, "vftables": [
         {"offset": 0, "methods": ["D::b1"]},
         {"offset": 8, "methods": ["D::b2"]},
         {"offset": 16, "methods": ["D::v"]}]},
]

#: A virtual base **shared by two bases**: ``struct W { virtual void w(); };
#: struct B1 : virtual W { virtual void b1(); }; struct B2 : virtual W {
#: virtual void b2(); }; struct D : B1, B2 { };``.  ``W`` is one subobject of
#: ``D``, so its entry of the array appears once -- ``D, B1, W, B2`` -- while
#: each of the two bases derives from it: the array a compiler writes, and the
#: one the builder could not build until round 284 (it expanded both bases'
#: hierarchies and wrote ``W`` twice).  ``D`` keeps ``B1``'s subobject at 0,
#: ``B2``'s at ``+0x8`` and the shared ``W`` at ``+0x10``.
VI_SHARED_CLASSES = [
    {"name": "W", "bases": [], "vftables": [{"offset": 0, "methods": ["W::w"]}]},
    {"name": "B1", "bases": [("W", 16, 8, 0, 16)], "chd_flags": 0x02,
     "vftables": [{"offset": 0, "methods": ["B1::b1"]},
                  {"offset": 16, "methods": ["B1::w"]}]},
    {"name": "B2", "bases": [("W", 16, 8, 0, 16)], "chd_flags": 0x02,
     "vftables": [{"offset": 0, "methods": ["B2::b2"]},
                  {"offset": 16, "methods": ["B2::w"]}]},
    {"name": "D", "bases": [("B1", 0, -1, 0), ("B2", 8, -1, 0)], "chd_flags": 0x02,
     "vftables": [{"offset": 0, "methods": ["D::b1"]},
                  {"offset": 8, "methods": ["D::b2"]},
                  {"offset": 16, "methods": ["D::w"]}]},
]

VI_ONLY_VIRTUAL_VFTABLES_CLASSES = [
    {"name": "V1", "bases": [], "vftables": [{"offset": 0, "methods": ["V1::v1"]}]},
    {"name": "V2", "bases": [], "vftables": [{"offset": 0, "methods": ["V2::v2"]}]},
    {"name": "D", "bases": [("V1", 0, 0, 0, 8), ("V2", 0, 0, 4, 16)],
     "chd_flags": 0x02, "vftables": [{"offset": 8, "methods": ["D::v1"]},
                                    {"offset": 16, "methods": ["D::v2"]}]},
]

VI_NO_OWN_VFTABLE_CLASSES = [
    {"name": "V", "bases": [], "vftables": [{"offset": 0, "methods": ["V::v"]}]},
    {"name": "D", "bases": [("V", 0, 0, 0, 8)], "chd_flags": 0x02, "vftables": [
        {"offset": 8, "methods": ["D::v"]}]},
    {"name": "M", "bases": ["D"], "vftables": [{"offset": 8, "methods": ["M::v"]}]},
]

VI_NESTED_CLASSES = [
    {"name": "W", "bases": [], "vftables": [{"offset": 0, "methods": ["W::w"]}]},
    {"name": "V2", "bases": [("W", 0, 8, 0, 16)], "chd_flags": 0x02, "vftables": [
        {"offset": 0, "methods": ["V2::v2"]},
        {"offset": 16, "methods": ["V2::w"]}]},
    {"name": "D", "bases": [("V2", 0, 8, 0, 16)], "chd_flags": 0x02, "vftables": [
        {"offset": 0, "methods": ["D::d"]},
        {"offset": 16, "methods": ["D::v2"]},
        {"offset": 32, "methods": ["D::w"]}]},
]
