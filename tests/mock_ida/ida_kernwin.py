"""Mock of ida_kernwin (UI helpers are recorded, never displayed)."""
import re

import image

# Docking positions, the `orient` of set_dock_pos(): kernwin.hpp:220-235.
DP_LEFT = 0x0001
DP_TOP = 0x0002
DP_RIGHT = 0x0004
DP_BOTTOM = 0x0008
DP_INSIDE = 0x0010
DP_BEFORE = 0x0020
DP_TAB = 0x0040
DP_FLOATING = 0x0080
DP_SZHINT = 0x0100

# The `flags` of attach_action_to_menu(): kernwin.hpp:137-142.
SETMENU_POSMASK = 0x3
SETMENU_INS = 0x0
SETMENU_APP = 0x1
SETMENU_FIRST = 0x2
SETMENU_UNUSED = 0x4
SETMENU_ENSURE_SEP = 0x8

# action_state_t, what action_handler_t.update() returns: kernwin.hpp:3169-3188.
AST_ENABLE_ALWAYS = 0
AST_ENABLE_FOR_IDB = 1
AST_ENABLE_FOR_WIDGET = 2
AST_ENABLE = 3
AST_DISABLE_ALWAYS = 4
AST_DISABLE_FOR_IDB = 5
AST_DISABLE_FOR_WIDGET = 6
AST_DISABLE = 7

# The id of the disassembly view: kernwin.hpp:2875.
BWN_DISASM = 27

# The flags of jumpto(): kernwin.hpp:4872-4886.
UIJMP_DONTPUSH = 0x0002
UIJMP_REVEAL = 0x1 << 16
UIJMP_ACTIVATE = (0x2 << 16) | UIJMP_REVEAL

MESSAGES = []
#: ``{timer: interval}`` of the timers registered with ``register_timer()``, the
#: way IDA's main loop keeps them: a callback answers the next interval, or -1
#: to have IDA drop the timer (kernwin.hpp:5579-5582)
TIMERS = {}
#: model a text-mode IDA (idalib/idat), where "registration fails and nullptr is
#: returned" (kernwin.hpp:5576).  ``HEADLESS[0]`` so a test can flip it.
HEADLESS = [False]
ACTIONS = {}
#: ``{name: (label, menupath)}`` of the menus a plugin created with
#: ``create_menu()``.  The name "must be unique" (kernwin.hpp:5716), so a second
#: creation is a ``False`` -- which is what a reload sees (round 116).
MENUS = {}
POPUP_ATTACHMENTS = []
MENU_ATTACHMENTS = []
TOOLBAR_ATTACHMENTS = []
TOOLBARS = {}
CHOSERS = []
DOCK_CALLS = []


def msg(message):
    MESSAGES.append(message)
    print(message, end="")


def warning(message):
    MESSAGES.append(message)


#: every address handed to jumpto(), in order (the tests read this)
JUMPED = []

#: and every call, with the two arguments the answer does not depend on
#: (``opnum`` is the x coordinate, ``uijmp_flags`` the ``UIJMP_`` flags)
JUMP_CALLS = []

#: the addresses IDA refuses to jump to: ``jumpto()`` answers False for them
#: ("``\return`` success", kernwin.hpp:5335) and a test that needs that answer
#: adds an address here (round 90)
REFUSED_JUMPS = set()


def jumpto(ea, opnum=-1, uijmp_flags=UIJMP_ACTIVATE):
    """``jumpto(ea_t ea, int opnum=-1, int uijmp_flags=UIJMP_ACTIVATE)``.

    "Jump to the specified address (::ui_jumpto)" (kernwin.hpp:5331); ``opnum``
    is "-1: don't change x coord" (:5333).  ``idc.jumpto`` is this function
    (idc.py:573), and the model used to have it *only* in ``idc`` -- with no way
    to answer False at all, which is why the plugin never had to read the
    answer (round 90).
    """
    JUMPED.append(ea)
    JUMP_CALLS.append((ea, opnum, uijmp_flags))
    return ea not in REFUSED_JUMPS


def set_dock_pos(src_ctrl, dest_ctrl, orient, left=0, top=0, right=0, bottom=0):
    """``set_dock_pos()`` -- kernwin.hpp:5495, ``apidoc/ida_kernwin.py``.

    The model used to take ``(widget, dock_to, position, size, x, y)``: the
    first three were the same thing under other names, but ``size``/``x``/``y``
    do not exist and ``left``/``top``/``right``/``bottom`` (the optional pixel
    adjustments) did, so a call the model accepted could be a call IDA rejects.
    """
    DOCK_CALLS.append((src_ctrl, dest_ctrl, orient))
    return True


def load_custom_icon(file_name=None, data=None, format=None):
    """``(file_name, data, format)`` -- the model had them as (data, format, path)."""
    return 0x1234


def free_custom_icon(icon_id):
    return True


def create_toolbar(name, label, hotkey=""):
    TOOLBARS[name] = label
    return True


def attach_action_to_toolbar(toolbar, action_name):
    if (toolbar, action_name) not in TOOLBAR_ATTACHMENTS:
        TOOLBAR_ATTACHMENTS.append((toolbar, action_name))
    return True


def detach_action_from_toolbar(toolbar, action_name):
    if (toolbar, action_name) in TOOLBAR_ATTACHMENTS:
        TOOLBAR_ATTACHMENTS.remove((toolbar, action_name))
    return True


def delete_toolbar(name):
    return True


UPDATED_ICONS = []


def update_action_icon(action_name, icon):
    UPDATED_ICONS.append((action_name, icon))
    return True


def open_navband_window(ea, zoom):
    return None


def get_screen_ea():
    return image.IMAGE.segments[0].start_ea if image.IMAGE.segments else 0


#: what ask_file() was asked, in order: (for_saving, defval, prompt)
ASKED_FILES = []
#: what ask_file() answers: a path, or None for "the dialog was canceled".  A
#: test writes the path here instead of replacing the function, which is the
#: only way to see what the plugin asked *and* what it did with the answer.
FILE_ANSWER = {"value": None}


def ask_file(for_saving, defval, prompt):
    """``apidoc/ida_kernwin.py`` -- three *required* arguments, all recorded.

    The model had ``ask_file(save, default_name="", filters="", caption="")``,
    so a call with one argument passed here and would be a TypeError inside
    IDA.  Nothing in the plugin calls it that way, which is exactly why the
    model has to be as strict as the real function.

    The arguments are also kept: ``for_saving`` is "Whether the file will be
    used for saving" (apidoc/ida_kernwin.py:245) and ``prompt`` is "the dialog
    title, optionally prefixed with a filter" (:247), so a dialog that says the
    wrong thing is a defect the model used to throw away (round 86).
    """
    ASKED_FILES.append((for_saving, defval, prompt))
    return FILE_ANSWER["value"]


#: the questions ask_yn() was asked, in order
ASKED = []
#: what ask_yn() answers: ASKBTN_YES, ASKBTN_NO, ASKBTN_CANCEL -- or ``None``
#: for "the user pressed Enter", which is the default button
ASK_YN_ANSWER = {"value": 1}

#: ``kernwin.hpp:8359-8361`` -- the three answers a question can get
ASKBTN_YES = 1
ASKBTN_NO = 0
ASKBTN_CANCEL = -1


def ask_yn(deflt, prompt, *args):
    """``apidoc/ida_kernwin.py``: ``deflt`` is "the default choice, one of the
    ASKBTN_ constants" (:202), and the answer is "the selected button ... Esc
    returns ASKBTN_CANCEL" (:204-205).

    So a scripted answer of ``None`` means the user pressed Enter, and the model
    answers with ``deflt`` -- the parameter the model used to throw away, which
    made a question whose Enter meant Yes look like one whose Enter meant No
    (round 86).
    """
    # ``*args`` is the C ``AS_PRINTF(2, 3)`` printf form (kernwin.hpp:8391)
    ASKED.append(prompt % args if args else prompt)
    if ASK_YN_ANSWER["value"] is None:
        return deflt
    return ASK_YN_ANSWER["value"]


def get_action_label(name):
    """The label of a registered action, or ``None`` (kernwin.hpp:6235-6240).

    ``get_action_label()`` takes the label as an *out* parameter; in Python the
    SWIG ``%apply qstring *result { qstring *label }`` (swig/kernwin.i:14) makes
    it a result, and IDA answers ``None`` when it has no action by that name.
    """
    desc = ACTIONS.get(name)
    return None if desc is None else desc.label


class _timer_t(object):
    """A registered timer: the interval and the callback IDA would call."""

    def __init__(self, interval, callback):
        self.interval = interval
        self.callback = callback

    def __repr__(self):
        return "<timer %dms>" % (self.interval,)


def register_timer(interval, callback):
    """Register a timer; ``None`` where IDA has none (kernwin.hpp:5575-5592).

    "GUI-only: in headless builds (idalib/idat) registration fails and nullptr
    is returned" (:5576).  The IDAPython wrapper also answers ``None`` for a
    callback that is not callable (pywraps/py_kernwin.hpp:41-43).
    """
    if HEADLESS[0] or not callable(callback):
        return None
    timer = _timer_t(interval, callback)
    TIMERS[timer] = interval
    return timer


def unregister_timer(timer_obj):
    """Unregister a timer; ``False`` for one IDA does not have (kernwin.hpp:5595-5598)."""
    if timer_obj not in TIMERS:
        return False
    del TIMERS[timer_obj]
    return True


def get_kernel_version():
    """The kernel version string; the mock models IDA 9.5."""
    return "9.5.241209"


#: the rows of a chooser, by title: ``{title: [(texts, color), ...]}``.  Empty
#: by default, which is what IDA does when a chooser has no rows yet (and what
#: makes the color detection fall back to its defaults).
CHOOSER_ROWS = {}


class chooser_item_attrs_t(object):
    """``kernwin.hpp:3352-3367`` -- what ``ui_get_chooser_item_attrs`` fills."""

    def __init__(self, color=-1, flags=0):
        self.cb = 12                       # sizeof(chooser_item_attrs_t)
        self.flags = flags                 # CHITEM_*
        self.color = color


class chooser_row_info_t(object):
    def __init__(self, texts, color=-1):
        self.texts = list(texts)
        self.attrs = chooser_item_attrs_t(color)


def get_chooser_obj(chooser_caption):
    """``kernwin.hpp:7438`` -- the object behind a chooser's caption, or ``None``.

    ``ui_get_chooser_obj`` asks the kernel for the chooser on screen; the model
    keeps the ones the tests built (``CHOSERS``), which is the same answer for a
    session with one window of that name open.
    """
    for chooser in CHOSERS:
        if getattr(chooser, "title", None) == chooser_caption:
            return chooser
    return None


def get_chooser_rows(cri, chooser, what):
    """``kernwin.hpp:7458-7462`` -- ``what`` is "either one of the GCRF_ flags,
    or a row index".

    The model used to call the parameter ``flags`` and to ignore it, so asking
    for row 0 (the plugin's cheap probe: "does this chooser have rows at all?")
    and asking for ``GCRF_ALL`` were the same call here.  Row indices and the
    ``GCRF_*`` flags are told apart by the high bit (:3402).

    Whether the kernel *appends* to ``out`` or replaces its contents is not
    documented; the model replaces, which is what the plugin needs, and §7 of
    ``docs/ida-9.5-api-check.md`` records the question.
    """
    rows = CHOOSER_ROWS.get(chooser) or []
    built = [chooser_row_info_t(*row) if isinstance(row, tuple) else row
             for row in rows]
    if what & GCRF_HIGH_BIT:
        if what == GCRF_ALL:
            cri.rows = list(built)
        elif what == GCRF_HEADER:
            cri.rows = []                      # the mock has no header text
        else:
            cri.rows = []                      # SELECTION/CURRENT: no state modelled
    else:
        cri.rows = built[what:what + 1]
    return True


class chooser_row_info_vec_t(object):
    def __init__(self):
        self.rows = []

    def size(self):
        return len(self.rows)

    def clear(self):
        del self.rows[:]

    def __iter__(self):
        return iter(self.rows)


class action_handler_t(object):
    def __init__(self):
        pass

    def activate(self, ctx):
        return 0

    def update(self, ctx):
        return AST_ENABLE_ALWAYS


class action_desc_t(object):
    def __init__(self, name, label, handler, shortcut=None, tooltip=None, icon=-1):
        self.name = name
        self.label = label
        self.handler = handler
        self.shortcut = shortcut
        self.tooltip = tooltip
        self.icon = icon


def register_action(desc):
    if desc.name in ACTIONS:
        return False
    ACTIONS[desc.name] = desc
    return True


def unregister_action(name):
    """Unregister an action; the model also takes its menu/toolbar places down.

    Whether IDA does that is *not* documented -- `unregister_action()` is
    "Delete a previously-registered action" (kernwin.hpp:5653), and taking an
    entry down is `detach_action_from_menu()` (:5763) -- so the plugin detaches
    explicitly before registering again (round 106) and does not depend on this.
    """
    ACTIONS.pop(name, None)
    for menu_path, action_name in list(MENU_ATTACHMENTS):
        if action_name == name:
            MENU_ATTACHMENTS.remove((menu_path, action_name))
    for toolbar, action_name in list(TOOLBAR_ATTACHMENTS):
        if action_name == name:
            TOOLBAR_ATTACHMENTS.remove((toolbar, action_name))
    return True


def create_menu(name, label, menupath=None):
    """``\\return`` success (kernwin.hpp:5719, the declaration is :5720)."""
    if name in MENUS:
        return False
    MENUS[name] = (label, menupath)
    return True


def delete_menu(name):
    """``\\return`` success (kernwin.hpp:5731, the declaration is :5732)."""
    return MENUS.pop(name, None) is not None


def attach_action_to_menu(menu_path, name, flags=0):
    if (menu_path, name) in MENU_ATTACHMENTS:
        return False
    MENU_ATTACHMENTS.append((menu_path, name))
    return True


def detach_action_from_menu(menu_path, name):
    if (menu_path, name) in MENU_ATTACHMENTS:
        MENU_ATTACHMENTS.remove((menu_path, name))
    return True


def attach_action_to_popup(widget, popup_handle, name, flags=0):
    POPUP_ATTACHMENTS.append((widget, popup_handle, name))
    return True


class UI_Hooks(object):
    def __init__(self):
        self.hooked = False

    def hook(self):
        self.hooked = True
        return True

    def unhook(self):
        self.hooked = False
        return True


# Chooser flags, the `flags` of Choose.__init__(): kernwin.hpp:3202-3274.
CH_MODAL = 0x00000001
CH_KEEP = 0x00000002
CH_MULTI = 0x00000004
CH_MULTI_EDIT = 0x00000008
CH_NOBTNS = 0x00000010
CH_ATTRS = 0x00000020
CH_UNUSED = 0x00000040
CH_FORCE_DEFAULT = 0x00000080
CH_CAN_INS = 0x00000100
CH_CAN_DEL = 0x00000200
CH_CAN_EDIT = 0x00000400
CH_CAN_REFRESH = 0x00000800
CH_RENAME_IS_EDIT = 0x00040000
CH_HAS_DIFF = 0x10000000
CH_NO_SORT = 0x20000000

# The dirtree bits are "obsolete" in 9.5 (kernwin.hpp:3258-3274) but the Python
# layer re-exports them under their historical names
# (pywraps/py_kernwin_choose.py:443-451), which is how this plugin reaches them.
OBSOLETE_CH_HAS_DIRTREE = 0x02000000
OBSOLETE_CH_TM_FULL_TREE = 0x08000000
OBSOLETE_CH_NON_PERSISTED_TREE = 0x80000000
OBSOLETE_CHCOL_INODENAME = 0x00400000
CH_HAS_DIRTREE = OBSOLETE_CH_HAS_DIRTREE
CH_TM_FULL_TREE = OBSOLETE_CH_TM_FULL_TREE
CH_NON_PERSISTED_TREE = OBSOLETE_CH_NON_PERSISTED_TREE
CHCOL_INODENAME = OBSOLETE_CHCOL_INODENAME

# The `flags` of get_chooser_rows(): kernwin.hpp:3400-3412.
GCRF_HIGH_BIT = 0x8000000000000000
GCRF_HEADER = GCRF_HIGH_BIT | 0
GCRF_SELECTION = GCRF_HIGH_BIT | 1
GCRF_CURRENT = GCRF_HIGH_BIT | 2
GCRF_ALL = GCRF_HIGH_BIT | 3

# Column types; the low bits are a format mask: kernwin.hpp:3287-3318.
CHCOL_PLAIN = 0x00000000
CHCOL_PATH = 0x00010000
CHCOL_HEX = 0x00020000
CHCOL_DEC = 0x00030000
CHCOL_EA = 0x00040000
CHCOL_FNAME = 0x00050000
CHCOL_SIZE = 0x00060000
CHCOL_TIMESTAMP = 0x00070000
CHCOL_FORMAT = 0x000F0000
CHCOL_DEFHIDDEN = 0x00100000
CHCOL_DRAGHINT = 0x00200000
CHCOL_CHECKBOX = 0x00800000


#: The callback table of the SWIG chooser wrapper (py_kernwin_choose.hpp:280-306):
#: (callback, feature bit the wrapper derives from it, flag bits it then adds,
#: "is this callback mandatory?").  A feature of 0 marks a mandatory callback
#: (:289-290).  py_kernwin_choose.hpp:327 raises
#: "Missing or invalid mandatory '%s' callback" for one of those, and :320 ORs
#: the flag bits into the chooser flags itself -- which is why a 9.5 chooser
#: shows a tree without being asked to.
_CHOOSER_CALLBACKS = (
    ("OnInit", 0x0001, 0, False),
    ("OnGetSize", 0, 0, True),
    ("OnGetLine", 0, 0, True),
    ("OnGetIcon", 0x0002, 0, False),
    ("OnGetLineAttr", 0x0004, 0, False),
    ("OnInsertLine", 0x0008, CH_CAN_INS, False),
    ("OnDeleteLine", 0x0010, CH_CAN_DEL, False),
    ("OnEditLine", 0x0020, CH_CAN_EDIT, False),
    ("OnSelectLine", 0x0040, 0, False),
    ("OnCheckedLine", 0x10000, 0, False),
    ("OnRefresh", 0x0080, CH_CAN_REFRESH, False),
    ("OnSelectionChange", 0x0100, 0, False),
    ("OnClose", 0x0200, 0, False),
    ("OnGetEA", 0x0800, 0, False),
    ("OnGetDirTree", 0x1000, CH_HAS_DIRTREE, False),
    ("OnIndexToInode", 0x2000, CH_HAS_DIRTREE, False),
    ("OnIndexToDiffpos", 0x4000, CH_HAS_DIFF, False),
    ("OnLazyLoadDir", 0x8000, CH_HAS_DIRTREE, False),
)


class Choose(object):
    # what the 9.5 chooser exposes as class attributes (py_kernwin_choose.py)
    CH_MODAL = CH_MODAL
    CH_KEEP = CH_KEEP
    CH_MULTI = CH_MULTI
    CH_ATTRS = CH_ATTRS
    CH_CAN_INS = CH_CAN_INS
    CH_CAN_DEL = CH_CAN_DEL
    CH_CAN_EDIT = CH_CAN_EDIT
    CH_NO_SORT = CH_NO_SORT
    CH_RENAME_IS_EDIT = CH_RENAME_IS_EDIT
    CH_HAS_DIRTREE = CH_HAS_DIRTREE
    CH_TM_FULL_TREE = CH_TM_FULL_TREE
    CH_NON_PERSISTED_TREE = CH_NON_PERSISTED_TREE
    OBSOLETE_CHCOL_INODENAME = OBSOLETE_CHCOL_INODENAME
    CHCOL_PLAIN = CHCOL_PLAIN
    CHCOL_PATH = CHCOL_PATH
    CHCOL_HEX = CHCOL_HEX
    CHCOL_DEC = CHCOL_DEC
    CHCOL_EA = CHCOL_EA
    CHCOL_FNAME = CHCOL_FNAME
    CHCOL_FORMAT = CHCOL_FORMAT
    CHCOL_DEFHIDDEN = CHCOL_DEFHIDDEN
    CHCOL_DRAGHINT = CHCOL_DRAGHINT
    CHCOL_INODENAME = CHCOL_INODENAME

    # the answer of ins()/del()/edit()/enter()/refresh(), one scalar each:
    # ``NOTHING_CHANGED 0``, ``ALL_CHANGED 1``, ``SELECTION_CHANGED 2``
    # (py_kernwin_choose.py:101-104).  They were tuples here until round 163,
    # which is what an example *returns* -- ``(Choose.ALL_CHANGED, n)`` -- and
    # not what the constant is, so the plugin's ``(Choose.NOTHING_CHANGED, )``
    # was a tuple inside a tuple and no test could tell.
    NOTHING_CHANGED = 0
    ALL_CHANGED = 1
    SELECTION_CHANGED = 2
    #: the choosers ``Refresh()`` was called on, in order
    REFRESHED = []

    def __init__(self, title, cols, flags=0, icon=-1, popup_names=None):
        self.title = title
        self.cols = cols
        self.flags = flags
        self.icon = icon
        self.shown = False
        #: what the wrapper derives from the callbacks the object overrides
        #: (py_kernwin_choose.hpp:313-321). It is internal to the wrapper there
        #: and named after the model here.
        self.mock_features = 0
        for callback, feature, flag, mandatory in _CHOOSER_CALLBACKS:
            if callable(getattr(self, callback, None)):
                self.mock_features |= feature
                self.flags |= flag
            elif mandatory:
                raise ValueError(
                    "Missing or invalid mandatory '%s' callback" % callback)
        CHOSERS.append(self)

    def Show(self, modal=False):
        self.shown = True
        self.OnInit()
        return True

    def Refresh(self):
        """``choose_refresh()``: the widget reads OnGetSize()/OnGetLine() again.

        "Causes the refresh callback to trigger" (py_kernwin_choose.py:232), and
        the chooser's standard Refresh action does the same thing -- a filter
        that changes the rows has to be able to say so (round 127).

        The argument is the selection, and its shape is the wrapper's: a
        ``CH_MULTI`` chooser is refreshed through ``refresh(sizevec_t *)``, whose
        callback gets the list of the selected rows (py_kernwin_choose.hpp:847-850
        and :752-753), and a single-selection one through ``refresh(ssize_t)``,
        which gets the row (round 193: this passed the integer ``-1`` to both).
        """
        Choose.REFRESHED.append(self)
        callback = getattr(self, "OnRefresh", None)
        if callable(callback):
            return callback([-1] if self.flags & CH_MULTI else -1)
        return True

    def OnInit(self):
        return True

    def Close(self):
        self.shown = False
        if hasattr(self, "OnClose"):
            self.OnClose()



class _MOCK_Group(object):
    """The integer a group control holds, and the form passes to IDA.

    One bit per checkbox, one position per radio item
    (py_kernwin_askform.py:336-393), so ``0`` is a real answer here -- the
    mock kept one flag per item instead, and that flag could say "off" in a
    place the SDK has no "off" (round 154).
    """

    def __init__(self, names):
        self.names = names
        self.value = 0


class _MOCK_Radio(object):
    """One item of a radio group.

    ``selected`` is not a flag of its own: it says whether the group's value is
    this item's position, and the setter **ignores its argument**
    (``py_kernwin_askform.py:387-393``).  Writing ``selected = False`` therefore
    *selects* the item, which is what the SDK does too (round 154).
    """

    def __init__(self, group, pos):
        self.parent = group
        self.pos = pos

    @property
    def selected(self):
        return self.parent.value == self.pos

    @selected.setter
    def selected(self, value):
        self.parent.value = self.pos


class _MOCK_Check(object):
    """One item of a checkbox group: one bit of the group's value
    (``py_kernwin_askform.py:364-376``)."""

    def __init__(self, group, pos):
        self.parent = group
        self.pos = pos

    @property
    def checked(self):
        return bool(self.parent.value & (1 << self.pos))

    @checked.setter
    def checked(self, value):
        if value:
            self.parent.value |= 1 << self.pos
        else:
            self.parent.value &= ~(1 << self.pos)


class Form(object):
    #: Execute() answers 1 for OK and 0 for cancel
    #: (py_kernwin_askform.py:1228-1240); IDA has no constant for it, so this
    #: mock knob is named after the mock, not after the SDK.
    MOCK_EXECUTE_RESULT = 0
    EXECUTED = []
    FREED = []
    #: the controls ``EnableField(ctrl, False)`` has disabled and not given back
    DISABLED = []

    class FormChangeCb(object):
        def __init__(self, func):
            self.func = func

    class RadGroupControl(_MOCK_Group):
        #: the item type of a radio group (`R`): kernwin.hpp:8022-8036
        tag = "R"

        def __init__(self, names):
            _MOCK_Group.__init__(self, names)
            for pos, name in enumerate(names):
                setattr(self, name, _MOCK_Radio(self, pos))

    class ChkGroupControl(_MOCK_Group):
        #: the item type of a checkbox group (`C`): kernwin.hpp:8022-8036
        tag = "C"

        def __init__(self, names):
            _MOCK_Group.__init__(self, names)
            for pos, name in enumerate(names):
                setattr(self, name, _MOCK_Check(self, pos))

    @staticmethod
    def MOCK_check_form(text, controls):
        """Refuse the form texts IDA's own ``form()`` refuses.

        The mock recorded the text of a form without reading it, so a format
        string IDA will not compile was a string no test could see: the dialog
        opened as a warning box saying ``form: error at %/`` with the format
        string under it, and the options of the plugin were out of reach
        (round 150).  Only the grammar this plugin uses is checked, and each
        rule names the line of the SDK that states it:

        * ``{name}`` must name a control of the form
          (``py_kernwin_askform.py:1100``);
        * the change callback must be the first control, whatever the position
          of ``%/`` in the compiled string (``py_kernwin_askform.py:1119``);
        * the field id of a group is given once, between the brackets that
          close the group's last item (``kernwin.hpp:8030``);
        * a group box title is given in the first item of the box only
          (``kernwin.hpp:8042``).
        """
        # a group control adds its members as controls of their own
        # (py_kernwin_askform.py:1005-1019), so ``{rdata}`` names one
        known = dict(controls)
        for control in controls.values():
            for member in getattr(control, "names", ()):
                known[member] = getattr(control, member, control)

        found = re.finditer(r"\{([^{}]*)\}", text)
        names = [match.group(1) for match in found]
        for name in names:
            if name not in known:
                raise ValueError("No matching control '%s'" % name)

        for position, name in enumerate(names):
            if isinstance(known[name], Form.FormChangeCb) and position:
                raise ValueError("Control '%s' should be the first control in"
                                 " the form" % name)

        for name, control in controls.items():
            members = getattr(control, "names", None)
            if members is not None:
                Form._MOCK_check_group(text, name, members)

        Form.MOCK_check_compiled(Form.MOCK_compile(text, controls))

    @staticmethod
    def _MOCK_check_group(text, name, members):
        """``<label:type>ID>``: one id after the last item, title first."""
        marker = "{%s}" % name
        given = text.count(marker)
        if given != 1:
            raise ValueError(
                "the field id of group '%s' is given %d times; it goes once,"
                " after the group's last item (kernwin.hpp:8030)"
                % (name, given))
        spots = []
        for member in members:
            if text.count("{%s}" % member) != 1:
                raise ValueError("item '%s' of group '%s' does not appear"
                                 " exactly once" % (member, name))
            spots.append((text.find("{%s}" % member), member))
        spots.sort()
        at = text.find(marker)
        end = text.find(">", spots[-1][0])      # the '>' of the last item
        if at < spots[-1][0] or text[end + 1:at]:
            raise ValueError(
                "the field id of group '%s' does not follow the group's last"
                " item (kernwin.hpp:8030)" % name)
        for position, member in spots[1:]:
            title = Form._MOCK_title(text, position)
            if title:
                raise ValueError(
                    "the group box title '%s' is on item '%s', not on the"
                    " first item of group '%s' (kernwin.hpp:8042)"
                    % (title, member, name))

    @staticmethod
    def MOCK_ids(controls):
        """The field id of every control, in the order ``Add()`` numbers them.

        ``AddControls()`` walks ``sorted(controls)``; ``Add()`` numbers the
        control and then each item of a group in ``sorted()`` order
        (py_kernwin_askform.py:945-1019, 1022-1032).  Those numbers are what
        ``CompileEx()`` writes into the text -- which is why the items of a
        group carry ids that look shuffled.
        """
        ids, kinds = {}, {}
        next_id = 1
        for name in sorted(controls):
            ids[name] = next_id
            next_id += 1
            for item in sorted(getattr(controls[name], "names", ())):
                ids[item] = next_id
                next_id += 1
                kinds[item] = getattr(controls[name], "tag", "C")
        return ids, kinds

    @staticmethod
    def MOCK_compile(text, controls):
        """The format string IDA parses, as ``CompileEx()`` writes it.

        ``{FormChangeCb}`` becomes ``%/``, an item becomes its type and field
        id (``C3``), and a group becomes the id of the whole group, between the
        brackets that close its last item (py_kernwin_askform.py:1150-1180).
        """
        ids, kinds = Form.MOCK_ids(controls)
        group_of = {}
        for name, control in controls.items():
            for item in getattr(control, "names", ()):
                group_of[item] = name

        def tag(found):
            name = found.group(1)
            if isinstance(controls.get(name), Form.FormChangeCb):
                return "%/"
            if name in group_of:
                return "%s%d" % (kinds[name], ids[name])
            return "%d" % ids[name]

        return re.sub(r"\{([^{}]*)\}", tag, text)

    @staticmethod
    def _MOCK_spans(text):
        """``(start, end)`` of every ``<...>`` of a compiled text."""
        start = text.find("<")
        while start >= 0:
            end = text.find(">", start)
            if end < 0:
                raise ValueError("the '<' at %d has no '>'" % start)
            yield start, end
            start = text.find("<", end)

    @staticmethod
    def MOCK_check_compiled(compiled):
        """What IDA needs of the string it is given, not the one Python writes.

        ``%/`` is the only format specifier this dialog has, and it is the
        change callback (kernwin.hpp:7871-7880); a field is
        ``<#item hint[#title[#hint]]#label:type:width:swidth:@hlp[]>``, so the
        first colon of a field starts its type and a label may not hold one
        (kernwin.hpp:7925-7927).  The dialog has group items only, so their
        type and id are all the model has to know.
        """
        if compiled.count("%") != 1 or compiled.count("%/") != 1:
            raise ValueError("a '%' that is not the change callback:"
                             " kernwin.hpp:7916-7920")
        for start, end in Form._MOCK_spans(compiled):
            body = compiled[start + 1:end].split("#")[-1]
            if body.count(":") != 1:
                raise ValueError(
                    "the label '%s' holds a colon: a field is"
                    " <label:type:width:swidth:@hlp[]> (kernwin.hpp:7925-7927)"
                    % body)
            label, _, field = body.partition(":")
            if not re.match(r"^[CcRr]\d+$", field.strip()):
                raise ValueError("'%s' is not the type and id of a group"
                                 " item: kernwin.hpp:8022-8036"
                                 % field.strip())

    @staticmethod
    def _MOCK_title(text, position):
        """The group box title of the item that holds ``position``, or None."""
        start = text.rfind("<", 0, position)
        end = text.find(">", position)
        if start < 0 or end < 0:
            return None
        # <#item hint[#group box title[#group box hint]]#label:type>
        parts = text[start + 1:end].split("#")
        if len(parts) > 3 and not parts[0]:
            return parts[2]
        return None

    def __init__(self, form, controls):
        """``Form(form, controls)``: the two the SDK's own constructor takes.

        It used to be ``*args, **kwargs``, so ``Form()`` with no argument was a
        form here and a ``TypeError`` in IDA -- the shape the `signatures` check
        found once it began reading the SDK's Python *classes* (round 207).
        """
        self.args = (form, controls)
        self.controls = controls if isinstance(controls, dict) else {}
        #: name -> control, filled by ``Compile()`` and not before
        self.fields = {}
        if isinstance(form, str):
            Form.MOCK_check_form(form, self.controls)

    def Compile(self):
        """Give the form its controls, as the SDK's ``Compile()`` does: the
        constructor of the real class only remembers them
        (py_kernwin_askform.py:1203), so a form
        that writes a control before compiling has nothing to write to."""
        for name, control in self.controls.items():
            # every control is an attribute of the form, a group included
            # (py_kernwin_askform.py:960), and a group's items after it
            # (:971, :1005-1019)
            setattr(self, name, control)
            self.fields[name] = control
            for item in getattr(control, "names", ()):
                setattr(self, item, getattr(control, item))
                self.fields[item] = getattr(control, item)
        return True

    def Execute(self):
        Form.EXECUTED.append(self)
        return Form.MOCK_EXECUTE_RESULT

    def Free(self):
        Form.FREED.append(self)
        return True

    def EnableField(self, ctrl, enable):
        """``EnableField(ctrl, enable)``: a disabled control cannot be clicked.

        The answer used to be thrown away, so "the dialog greys out the options
        it has turned off" was a claim no test could see (round 126).  The two
        parameters are the SDK's own (round 207): ``*args`` accepted
        ``EnableField(ctrl)``, which IDA raises a ``TypeError`` for.
        """
        control = ctrl
        if enable:
            if control in Form.DISABLED:
                Form.DISABLED.remove(control)
        elif control not in Form.DISABLED:
            Form.DISABLED.append(control)
        return True

    def SetControlValue(self, ctrl, value):
        """Set a checkbox or a radio button, like the real form does.

        The first parameter is called ``ctrl`` because that is its name in the
        SDK (`py_kernwin_askform.py`), and the `signatures` check compares the
        names too -- as a hint, since the plugin passes them by position
        (round 207).
        """
        if hasattr(ctrl, "checked"):
            ctrl.checked = bool(value)
        elif hasattr(ctrl, "selected"):
            ctrl.selected = bool(value)
        return True

    def GetControlValue(self, ctrl):
        """``GetControlValue(ctrl)``: the value of the control, as the form has it.

        It answered a hard ``0`` for every control, so a test could not tell a
        ticked box from an unticked one; the parameter was not even named.  Both
        were found when the `signatures` check began reading the SDK's Python
        classes and compared this signature with `py_kernwin_askform.py:1325`
        (round 207).
        """
        if hasattr(ctrl, "checked"):
            return int(bool(ctrl.checked))
        if hasattr(ctrl, "selected"):
            return int(bool(ctrl.selected))
        return 0
