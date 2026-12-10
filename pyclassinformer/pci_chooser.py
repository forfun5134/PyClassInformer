import ida_kernwin
import ida_idaapi

ida_idaapi.require("pyclassinformer")
# ``require`` *reloads* the module it is given (py_idaapi.py:60), so a module
# that registers actions has to load ``ida_compat`` through it as well -- with a
# plain ``import`` it can keep a copy from before a reload, and the record of
# what this session registered would then live in two module objects (round 89)
ida_idaapi.require("pyclassinformer.ida_compat")
ida_idaapi.require("pyclassinformer.pci_utils")
ida_idaapi.require("pyclassinformer.pci_report")
import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.pci_utils as pci_utils
import pyclassinformer.pci_report as pci_report
import pyclassinformer.msvc_rtti as msvc_rtti

#: the chooser that is currently displayed (used by the export actions)
CURRENT = {"chooser": None}

#: whether the context-menu failure has been said (once is enough: the menu is
#: shown every time the user right-clicks)
_POPUP_WARNED = ida_compat.SaidOnce()

#: the same for a double-click that cannot move the cursor (once per database:
#: the row is clicked again and again, the sentence would be noise, and the next
#: database says its own -- round 137)
_JUMP_WARNED = ida_compat.SaidOnce()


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


#: The entries of the *window* rather than of the menu bar -- the same
#: ``(name, label, what)`` shape as ``PORT_ACTIONS`` and ``EXPORT_ACTIONS``, so a
#: reader can count them, and so a test can tell the plugin's menu entries and
#: its view entries apart.  ``hide_library`` hides the library classes from the
#: list; it is offered in the context menu of the list only, because there is
#: nothing to hide when no list is open (round 127).
VIEW_ACTIONS = (("pyclassinformer:hide_library",
                 "PyClassInformer: Hide the library classes",
                 "hide_library"),)

#: the one view entry, for the code that registers and attaches it
FILTER_ACTION = VIEW_ACTIONS[0][:2]

#: Whether the library classes are hidden.  A *session* view, not a database
#: setting: a new list (a new run) shows what the last one showed, and closing
#: IDA forgets it.  The report, the export and the Method Classifier tree keep
#: every row -- the filter is about the window, not the data.
HIDE_LIBRARY = {"on": False}

#: the filter action whose registration failed, so a second attempt says it once
_FILTER_FAILED = {"said": False}


class filter_action_t(ida_kernwin.action_handler_t):
    """The context-menu entry: hide the library classes, or show them again."""

    def activate(self, ctx):
        chooser = CURRENT.get("chooser")
        if chooser is None:
            print("[PyClassInformer] Note: the list is not open, so there is "
                  "nothing to filter.")
            return 1
        chooser.toggle_library_filter()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


def register_filter_action(register=True):
    """Register (or unregister) the view entry; ``(ok, why)``.

    The name may be held by a copy of this plugin that a reload left behind, so
    it is taken back once and registered again -- the same two-round-trip the
    menu actions of :func:`register_export_actions` do (rounds 104 and 105).
    The handler reaches the *module's* ``CURRENT``, so the entry of an older copy
    still toggles the list that is open now.
    """
    name, label = FILTER_ACTION
    if not register:
        try:
            ida_kernwin.unregister_action(name)
        except Exception:
            pass                    # it was not there: nothing the user can see
        _FILTER_FAILED["said"] = False
        return True, ""
    desc = ida_kernwin.action_desc_t(name, label, filter_action_t(), None, label, -1)
    try:
        if ida_kernwin.register_action(desc):
            _FILTER_FAILED["said"] = False
            return True, ""
        ida_kernwin.unregister_action(name)
        if ida_kernwin.register_action(desc):
            _FILTER_FAILED["said"] = False
            return True, ""
    except Exception as e:
        return False, "{}: {}".format(type(e).__name__, e)
    return False, "the name is still taken"


EXPORT_ACTIONS = (
    ("pyclassinformer:export_json", "PyClassInformer: Export RTTI report as JSON...", "json"),
    ("pyclassinformer:export_csv", "PyClassInformer: Export RTTI report as CSV...", "csv"),
    ("pyclassinformer:export_text", "PyClassInformer: Export RTTI report as text...", "txt"),
)


class export_action_t(ida_kernwin.action_handler_t):
    """Export the data of the displayed chooser to a file."""

    def __init__(self, fmt):
        ida_kernwin.action_handler_t.__init__(self)
        self.fmt = fmt

    def activate(self, ctx):
        result = None
        chooser = CURRENT.get("chooser")
        if chooser is not None:
            try:
                # the chooser may outlive the database it was built from
                result = chooser.data
            except Exception:
                result = None
            # a list of another database is not this one's report, whatever it
            # still holds: the export goes on with "no run here" (round 140)
            if getattr(chooser, "database", None) != ida_compat.database_key():
                result = None
        if result is None:
            # no chooser and no run of this database: ``export_last()`` is the
            # sentence for that, and it tells "never ran" from "ran in another
            # database" (round 139)
            pci_report.export_last(fmt=self.fmt)
            return 1
        pci_report.export(result, fmt=self.fmt)
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


#: the ids whose registration failed, so that a second registration attempt
#: (the plugin registers again when it is loaded twice) does not repeat itself
_REGISTER_FAILED = set()

#: where the entries go (kernwin.hpp:5742-5754; ``SETMENU_APP`` is 0x1, :139)
#: the menu of round 116: this plugin creates it (``ida_compat.create_the_menu()``)
#: instead of attaching into ``Edit/Plugins/``, which IDA documents as not to be
#: changed (kernwin.hpp:5739-5741)
MENU_PATH = ida_compat.MENU_PATH
MENU_FLAGS = getattr(ida_kernwin, "SETMENU_APP", 0x1)


def register_export_actions(register=True, only=None):
    """Register (or unregister) the export actions and their menu entries.

    ``only`` is a set of names (round 113): a repair that knows exactly which
    entries are gone passes it, so the ones that are in the menu are not taken
    down and registered again; ``None`` is "all of them", which is what a load
    does.

    An action that IDA refuses is named: without the warning the export
    entries would simply not be in the menu, and nothing would say why.  IDA
    says so with the *answer* of ``register_action()``/``attach_action_to_menu()``
    (both are "``\\return`` success", ``kernwin.hpp:5645`` and ``:5752``) as well
    as with an exception, and both are read here (round 88).

    The failure is remembered, so registering twice does not print twice; a
    failure to *unregister* is not reported (nothing the user can see is
    missing).
    """
    for name, label, fmt in EXPORT_ACTIONS:
        if only is not None and name not in only:
            continue
        if not register:
            try:
                ida_compat.unregister_menu_action(name, MENU_PATH)
            except Exception:
                # the action is not there to remove: nothing the user can see
                pass
            _REGISTER_FAILED.discard(name)
            continue
        try:
            ok, why = ida_compat.register_menu_action(
                name, label, export_action_t(fmt), MENU_PATH, MENU_FLAGS)
        except Exception as e:
            ok, why = False, "{}: {}".format(type(e).__name__, e)
        if ok:
            _REGISTER_FAILED.discard(name)
            continue
        if name in _REGISTER_FAILED:
            continue
        _REGISTER_FAILED.add(name)
        print("[PyClassInformer] Warning: the export action \"{}\" could not be "
              "registered ({}). It is not in the {} menu."
              .format(label, why, ida_compat.MENU_LABEL))

    # the view entry lives and dies with these: it is registered when all of
    # them are, and taken down whenever they are.  It is registered last so the
    # first warning of a failed load is a menu entry -- the one a user misses
    if only is None:
        ok, why = register_filter_action(register=register)
        if not ok and not _FILTER_FAILED["said"]:
            _FILTER_FAILED["said"] = True
            print("[PyClassInformer] Warning: the \"{}\" entry could not be "
                  "registered ({}). It is not in the context menu of the "
                  "list.".format(FILTER_ACTION[1], why))


register_export_actions(register=True)


#: the order of the entries the context menu offers.  The three *port* entries
#: come first, and the JSON-in one before them: a window that shows the classes
#: is where a person looks for "import the names" (round 103 -- the entries were
#: only in *Edit/Plugins*, and a user went looking in the window itself).
POPUP_PORT_ORDER = ("apply", "check", "save")


def popup_entries():
    """``[(name, label)]`` of every entry the context menu of the list offers.

    The three entries of :mod:`pyclassinformer.pci_port` first (import, preview,
    save), then the three export ones this module owns.  ``pci_port`` is
    imported here rather than at the top of the file: it pulls in the parser, and
    a chooser must open (and offer its export entries) even when that import
    fails.  The failure is not silent where it matters -- ``pci_port`` says it
    itself when it cannot register an action, and the *PyClassInformer* menu of
    the menu bar is where the entries are supposed to be (round 116).
    """
    entries = []
    try:
        import pyclassinformer.pci_port as pci_port
        known = {what: (name, label)
                 for name, label, what in pci_port.PORT_ACTIONS}
        for what in POPUP_PORT_ORDER:
            if what in known:
                entries.append(known[what])
    except Exception:
        pass
    entries.extend((name, label) for name, label, _fmt in EXPORT_ACTIONS)
    # the view entry comes last: the three port and three export entries keep
    # the order of round 103, where a user went looking for the JSON door
    entries.extend((name, label) for name, label, _what in VIEW_ACTIONS)
    return entries


def chcol(name):
    """Resolve a CHCOL_* constant (see mc_tree.chcol)."""
    for obj in (ida_kernwin.Choose, ida_kernwin):
        value = getattr(obj, "CHCOL_" + name, None)
        if value is not None:
            return value
    return 0


class pci_chooser_t(ida_kernwin.Choose):

    def __init__(self, title, data, icon=-1, libcolor=0xffffffe9, defcolor=0xffffffff):
        cols = []
        for column in pci_report.COLUMNS:
            cols.append([column["title"], column["width"] | chcol(column["chcol"])])

        ida_kernwin.Choose.__init__(
            self,
            title,
            cols,
            flags=ida_kernwin.CH_MULTI|ida_kernwin.CH_ATTRS,
            icon=icon
        )
        self.data = data
        #: the database these rows were read from.  A window can outlive the
        #: ``File > Open`` that showed another database, and its rows are still
        #: the old one's addresses and classes (round 140)
        self.database = ida_compat.database_key()
        self.u = pci_utils.utils.get()
        #: every row, in the order the report sorts them; ``items`` is what the
        #: window shows, which may be a subset (round 127)
        self.rows = []
        for vftable_ea in pci_report.sorted_vftables(data):
            col = data[vftable_ea]
            values = pci_report.row_values(col, data, self.u, vftable=vftable_ea)
            self.rows.append(values + [col.libflag, vftable_ea])
        self.items = list(self.rows)
        self.hide_library = HIDE_LIBRARY["on"]

        self.libcolor = libcolor
        self.defcolor = defcolor
        #: the value of COL.libflag that means "part of a static library"; it is
        #: the same for every COL, so it is read from the class, not from an entry
        #: (a list built without parsing, e.g. an empty one, still works)
        self.libflag = msvc_rtti.RTTICompleteObjectLocator.LIBLIB
        self.apply_filter()
        CURRENT["chooser"] = self

    # ------------------------------------------------------------------
    # the view: every row, or the ones a person asked for
    # ------------------------------------------------------------------
    def apply_filter(self):
        """``items`` becomes the rows the filter leaves, in the same order."""
        if self.hide_library:
            self.items = [row for row in self.rows if row[-2] != self.libflag]
        else:
            self.items = list(self.rows)

    def toggle_library_filter(self):
        """Hide the library classes or show them again, and say what happened.

        ``Refresh()`` is what makes the window read the new rows: the chooser
        has a standard Refresh action (``py_kernwin_choose.py:232``) which
        triggers the same callback, so the way the plugin refreshes is the way
        the user does.
        """
        self.hide_library = not self.hide_library
        HIDE_LIBRARY["on"] = self.hide_library
        self.apply_filter()
        self.Refresh()
        if self.hide_library:
            print("[PyClassInformer] Hiding {} of {}: the report, the export "
                  "and the tree keep every row.".format(
                      msvc_rtti.plural(len(self.rows) - len(self.items),
                                       "library class", "library classes"),
                      msvc_rtti.plural(len(self.rows), "row")))
        else:
            print("[PyClassInformer] Showing all {} again, the library "
                  "classes included.".format(msvc_rtti.plural(len(self.rows), "row")))

    # ------------------------------------------------------------------
    # hierarchy helpers (kept for backwards compatibility)
    # ------------------------------------------------------------------
    def get_hierarychy(self, data, vftable_ea):
        return pci_report.hierarchy_summary(data[vftable_ea], data, self.u)

    def get_hierarychy_order(self, data, vftable_ea):
        return pci_report.hierarchy_order(data[vftable_ea])

    # ------------------------------------------------------------------
    # ida_kernwin.Choose implementation
    # ------------------------------------------------------------------
    def OnInit(self):
        return True

    def OnGetSize(self):
        return len(self.items)

    # The row callbacks are handed a row, not a list.  The two chooser classes of
    # the wrapper share them -- ``get_row()``/``get_ea()``/``get_line_attr()``
    # take ``size_t n`` (py_kernwin_choose.hpp:55-70) and the calls are made with
    # an integer (:484-485 for the colour, :534 for the address) -- while only the
    # *selection* callbacks get the selection as a list, from
    # ``py_chooser_multi_t::_call`` (:752-753).  Three ``isinstance(n, list)``
    # unwraps here said otherwise and nothing could reach them (round 193).

    def OnGetLine(self, n):
        return self.items[n][:-2]

    # for old versions of IDA -- which called this with a row: an older wrapper
    # had one class for both kinds of chooser and passed ``int(n)``, while the
    # 9.5 wrapper hands a multiple selection as the list of its rows
    # (py_kernwin_choose.hpp:752-753, the ``enter()`` path at :835-839)
    def OnSelectLine(self, n):
        if isinstance(n, list):
            n = n[0]
        _jump(self.items[n][-1])
        return (ida_kernwin.Choose.NOTHING_CHANGED, )

    def OnGetEA(self, n):
        return self.items[n][-1]

    def OnGetLineAttr(self, n):
        # change the line color if a class is a part of static linked libraries
        color = self.defcolor
        if self.items[n][-2] == self.libflag:
            color = self.libcolor
        return (color, 0)

    def OnPopup(self, widget, popup_handle):
        """Add the JSON and export entries to the context menu of the chooser.

        The three *port* entries (import, preview, save) come first and the
        three export ones after them (:func:`popup_entries`): the window shows
        the classes, so it is where a person looks for the JSON door -- the
        entries used to be only in *Edit/Plugins*, and a user who was told
        "there is a menu entry" right-clicked the list and found nothing (round
        103).

        A failure is said once per session: the context menu would otherwise
        be missing an entry with nothing to explain it.  The *PyClassInformer*
        menu of the menu bar still has them (round 116 took them out of
        *Edit/Plugins*), so the sentence says where to look.

        ``attach_action_to_popup()`` answers "``\\return`` success"
        (kernwin.hpp:6088), so a ``False`` is a failure too and is said the same
        way as an exception (round 89); the sentence names the first entry that
        did not make it.
        """
        failed = []
        for name, label in popup_entries():
            try:
                attached = ida_kernwin.attach_action_to_popup(widget, popup_handle, name)
            except Exception as e:
                failed.append((label, "{}: {}".format(type(e).__name__, e)))
                continue
            if not attached:
                failed.append((label, "attach_action_to_popup answered False"))
        if failed and "said" not in _POPUP_WARNED:
            _POPUP_WARNED.add("said")
            label, why = failed[0]
            print("[PyClassInformer] Warning: \"{}\" could not be added to the "
                  "context menu of the list ({}). The same entries are in the "
                  "{} menu.".format(label, why, ida_compat.MENU_LABEL))
        return 0

    def OnClose(self):
        if CURRENT.get("chooser") is self:
            CURRENT["chooser"] = None


def show_pci_chooser_t(data, icon=-1, modal=False, libcolor=0xffffffe9, defcolor=0xffffffff):
    title = "[PyClassInformer] " + msvc_rtti.plural(len(data), "vftable")
    c = pci_chooser_t(title, data, icon, libcolor, defcolor)
    c.Show(modal=modal)
    # keep a reference: IDA may garbage collect the chooser otherwise
    CURRENT["chooser"] = c
    return c
