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
_POPUP_WARNED = {"said": False}

#: the same for a double-click that cannot move the cursor (once per session:
#: the row is clicked again and again, and the sentence would be noise)
_JUMP_WARNED = {"said": False}


def _jump(ea):
    """Double-click a row: jump to ``ea``, say it once if IDA refuses.

    ``jumpto()`` answers "success" (kernwin.hpp:5335) and the answer used to be
    thrown away: the cursor did not move and nothing said why (round 90).
    """
    if ida_compat.jump_to(ea):
        return True
    if not _JUMP_WARNED.get("said"):
        _JUMP_WARNED["said"] = True
        print("[PyClassInformer] Warning: could not jump to {:#x} (jumpto() answered "
              "False). The cursor did not move.".format(ea))
    return False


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
        if result is None:
            result = pci_report.LAST_RESULT.get("result")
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
        self.u = pci_utils.utils.get()
        self.items = []
        for vftable_ea in pci_report.sorted_vftables(data):
            col = data[vftable_ea]
            values = pci_report.row_values(col, data, self.u, vftable=vftable_ea)
            self.items.append(values + [col.libflag, vftable_ea])

        self.libcolor = libcolor
        self.defcolor = defcolor
        #: the value of COL.libflag that means "part of a static library"; it is
        #: the same for every COL, so it is read from the class, not from an entry
        #: (a list built without parsing, e.g. an empty one, still works)
        self.libflag = msvc_rtti.RTTICompleteObjectLocator.LIBLIB
        CURRENT["chooser"] = self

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

    def OnGetLine(self, n):
        if isinstance(n, list):
            n = n[0]
        return self.items[n][:-2]

    # for old versions of IDA
    def OnSelectLine(self, n):
        # CH_MULTI passes a list.
        # Change it to integer before passing to jumpto.
        if isinstance(n, list):
            n = n[0]
        _jump(self.items[n][-1])
        return (ida_kernwin.Choose.NOTHING_CHANGED, )

    def OnGetEA(self, n):
        if isinstance(n, list):
            n = n[0]
        return self.items[n][-1]

    def OnGetLineAttr(self, n):
        # change the line color if a class is a part of static linked libraries
        if isinstance(n, list):
            n = n[0]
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
        if failed and not _POPUP_WARNED.get("said"):
            _POPUP_WARNED["said"] = True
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
