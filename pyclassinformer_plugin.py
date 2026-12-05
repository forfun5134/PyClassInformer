import ida_idaapi
import ida_kernwin

import os
import time

dirpath = os.path.dirname(os.path.abspath(__file__))
script_dir = os.path.join(dirpath, "pyclassinformer")
if not os.path.isdir(script_dir):
    script_dir = os.path.join(dirpath, "..", "pyclassinformer")

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.ida_compat")
ida_idaapi.require("pyclassinformer.qtutils")
import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.qtutils as qtutils

# for IDA 7.4 or earlier
try:
    g_flags = ida_idaapi.PLUGIN_MULTI
except AttributeError:
    g_flags = ida_idaapi.PLUGIN_DRAW

# for IDA 7.4 or earlier
try:
    g_obj = ida_idaapi.plugmod_t
except AttributeError:
    g_obj = object

g_plugmod_flag = False
if g_flags != ida_idaapi.PLUGIN_DRAW and g_obj != object:
    g_plugmod_flag = True


def _unregister_export_actions():
    """Remove the "Export RTTI report ..." actions of pci_chooser."""
    ida_idaapi.require("pyclassinformer.pci_chooser")
    import pyclassinformer.pci_chooser as pci_chooser
    pci_chooser.register_export_actions(register=False)


def _unregister_port_actions():
    """Remove the two "port the RTTI names" actions of pci_port."""
    ida_idaapi.require("pyclassinformer.pci_port")
    import pyclassinformer.pci_port as pci_port
    pci_port.register_port_actions(register=False)


def _load_port_actions():
    """Register the two "port the RTTI names" actions of pci_port.

    The module registers them when it is imported, but a plugin reload imports
    nothing (every module is still in ``sys.modules``) after term() removed
    them, so they are registered here again.
    """
    ida_idaapi.require("pyclassinformer.pci_port")
    import pyclassinformer.pci_port as pci_port
    pci_port.register_port_actions(register=False)
    pci_port.register_port_actions(register=True)


def _load_export_actions():
    """Register the "Export RTTI report ..." actions of pci_chooser again.

    A reload does not re-run a module's import-time registration (the module is
    still in ``sys.modules``), so the three export actions are registered here
    as well -- and ``register_menu_action()`` takes a name back when it finds it
    held by a copy of this plugin that is no longer in the record (round 104).
    """
    ida_idaapi.require("pyclassinformer.pci_chooser")
    import pyclassinformer.pci_chooser as pci_chooser
    pci_chooser.register_export_actions(register=True)


def _load_icon():
    path = os.path.join(script_dir, "pci_icon.png")
    try:
        with open(path, "rb") as f:
            data = f.read()
        return ida_kernwin.load_custom_icon(data=data, format="png")
    except Exception:
        # the icon is a nice to have, never let it break the plugin
        return -1


#: the number of entries this plugin registers: its own, the three port ones and
#: the three export ones.  ``_menu_entries()`` names them when the modules are
#: importable; this is what the count in the banner and the report is compared
#: with, so a module that will not import is *missing* and not invisible.
ENTRY_COUNT = 7

#: ``(module, exception)`` for each module ``_menu_entries()`` could not import
#: on its last call.  Reset by that call; read by the banner and the report.
_IMPORT_FAILURES = []


def _menu_entries():
    """``[(where, label, name)]`` of every entry this plugin adds to a menu.

    The plugin's own entry, the three of :mod:`pyclassinformer.pci_port` and the
    three of :mod:`pyclassinformer.pci_chooser`.  Each module is imported here
    and not at the top: a plugin whose parser fails to import must still be able
    to say *that*, which is what :func:`report_menu_entries` is for.

    The import is a plain one, *not* ``ida_idaapi.require()``: ``require``
    reloads a module it finds, and re-running ``pci_port`` would register its
    actions again while the user is only asking where they are.  A module the
    plugin never managed to load is imported (and so registers) here -- which is
    the fix as well as the report.
    """
    del _IMPORT_FAILURES[:]
    entries = [(pci_plugin_t.menu_path, pci_plugin_t.menu_label,
                pci_plugin_t.action_name)]
    for module_name, attribute in (("pyclassinformer.pci_port", "PORT_ACTIONS"),
                                   ("pyclassinformer.pci_chooser", "EXPORT_ACTIONS")):
        try:
            module = __import__(module_name, fromlist=["x"])
        except Exception as e:
            # its entries cannot even be named: a count of what is there would
            # look complete, which is how the banner of round 103 came to claim
            # six entries that a copy without its folder never had (round 108)
            _IMPORT_FAILURES.append((module_name, e))
            continue
        for name, label, _what in getattr(module, attribute, ()):
            entries.append((getattr(module, "MENU_PATH", "Edit/Plugins/"),
                            label, name))
    return entries


def _file_date(path):
    """The date of a file, for the "which copy is this?" line of the report."""
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(path)))
    except Exception as e:
        return "date not readable: %s" % (e,)


def report_menu_entries():
    """Print where each menu entry of this plugin is, and why one may be missing.

    Paste this into IDA's Python console when an entry is not where you expect
    it:

        import pyclassinformer_plugin as plugin; plugin.report_menu_entries()

    It answers with the session's own record -- the action API has no "is this
    in a menu" call (``ida_compat.menu_action_state()``) -- so "registered, not
    attached" is an entry IDA took out of the menu, and "not registered" is one
    it refused, which the Output window said at load time.
    """
    try:
        import pyclassinformer.pci_report as pci_report
        version = " " + pci_report.PLUGIN_VERSION
    except Exception:
        version = ""
    print("[PyClassInformer]%s, loaded from %s" % (version, os.path.abspath(dirpath)))
    # *which copy* and *which IDA* are the first two things to rule out, and
    # neither is in the record (round 109): the file the module was read from,
    # with its date, and the kernel version
    print("[PyClassInformer] IDA %s, plugin file %s (%s)" % (
        ida_kernwin.get_kernel_version(), os.path.abspath(__file__),
        _file_date(__file__)))
    print("[PyClassInformer] the entries of this session:")
    for where, label, name in _menu_entries():
        registered, attached = ida_compat.menu_action_state(name, where)
        ida_says = ida_compat.action_label_in_ida(name)
        if attached:
            state = "in the menu"
        elif registered:
            state = "registered, but not in the menu"
        else:
            state = "not registered -- the Output window says what IDA answered"
        if ida_says is None:
            # the record says this session registered it; IDA disagrees, which is
            # what a copy that unregistered the name behind the plugin's back
            # looks like -- and the one thing the record alone cannot show
            state += " (IDA has no action by that name)"
        elif isinstance(ida_says, str) and ida_says != label:
            # a different label means a *different copy* registered the name
            state += " (IDA's label is %r)" % (ida_says,)
        print("  %-14s %-62s %s" % (where, label, state))
    for module_name, error in _IMPORT_FAILURES:
        print("[PyClassInformer] %s could not be imported (%s), so its entries "
              "are not in the menu at all: is the pyclassinformer folder next to "
              "pyclassinformer_plugin.py, and complete?" % (module_name, error))
    if not _IMPORT_FAILURES:
        # the context menu would be missing exactly the entries that are
        # missing from *Edit/Plugins*, so the sentence is not said (round 108)
        print("[PyClassInformer] the JSON entries are also in the right-click "
              "menu of the result list; the JSON import needs a database that is "
              "open")


#: the owner of the entries, hung off ``ida_kernwin`` for the reason
#: ``ida_compat._REGISTRY`` is (round 89): a reload re-executes this module, and
#: a module-level name would come back empty while the entries are still in the
#: menu.  ``False`` means "a load is in progress": see :func:`_entry_owner`.
_OWNER = "_pyclassinformer_entry_owner"


def _entry_owner():
    """The plugmod that owns the menu entries, ``False`` mid-load, or ``None``."""
    return getattr(ida_kernwin, _OWNER, None)


def _set_entry_owner(value):
    setattr(ida_kernwin, _OWNER, value)


class pci_plugin_t(ida_idaapi.plugin_t):
    flags = g_flags
    comment = "Yet Another RTTI Parser"
    wanted_name = "PyClassInformer"
    wanted_hotkey = "Alt-Shift-L"
    help = "Press '" + wanted_hotkey + "' to display the " + wanted_name + " result."

    toolbar_displayed_name = wanted_name
    toolbar_name = toolbar_displayed_name + 'Toolbar'

    action_name = "pyclassinformer:execute"
    menu_path = "Edit/Plugins/"
    #: the text of the menu entry.  ``comment`` is what IDA's plugin list calls
    #: this plugin; in *Edit/Plugins* the entry is grouped with the six JSON and
    #: export ones under the name a person looks for (round 104) -- a menu entry
    #: called "Yet Another RTTI Parser" is one nobody scanning for
    #: "PyClassInformer" finds.
    menu_label = wanted_name + ": " + comment

    act_icon = _load_icon()

    class exec_pci_action(ida_kernwin.action_handler_t):
        def __init__(self, plugin):
            ida_kernwin.action_handler_t.__init__(self)
            import weakref
            self.v = weakref.ref(plugin)

        def activate(self, ctx):
            plugin = self.v()
            if plugin is not None:
                plugin.plugin_mod.run(None)

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    def missing_entries(self):
        """The unreadable truth about the menu: which entries are not attached."""
        return [name for where, _label, name in _menu_entries()
                if not ida_compat.menu_action_state(name, where)[1]]

    def put_the_entries_back(self, attempts=3):
        """Register again whatever is not in the menu by now; how many were out.

        Each of the three steps is idempotent: a name this session holds is
        taken back and registered again (`ida_compat.register_menu_action()`),
        and an entry that is already attached is left alone.  Three passes,
        because the thing that takes them out can land anywhere in the load
        (the object of a previous load is collected at an arbitrary moment); a
        failure in one step is said and does not stop the others.
        """
        out = len(self.missing_entries())
        for _attempt in range(attempts):
            if not out:
                break
            for step in (self.attach_to_menu_and_toolbar, _load_export_actions,
                         _load_port_actions):
                try:
                    step()
                except Exception as e:
                    ida_kernwin.msg("PyClassInformer: could not put the entries back "
                                    "(%s: %s).%s" % (type(e).__name__, e, os.linesep))
        return out

    def say_where_the_entries_are(self):
        """The banner of round 103, for the entries that are actually there.

        ``_menu_entries()`` is the list of seven; ``menu_action_state()`` is the
        record of what this session registered and attached.  When all seven are
        in, the sentence names the JSON ones and the right-click menu; when they
        are not, the count says so and points at the Output window and at
        ``report_menu_entries()``, instead of claiming what is missing.
        """
        entries = _menu_entries()
        there = [name for where, _label, name in entries
                 if ida_compat.menu_action_state(name, where)[1]
                 and ida_compat.action_label_in_ida(name) is not None]
        if not _IMPORT_FAILURES and len(there) == ENTRY_COUNT:
            ida_kernwin.msg("The JSON entries (import, preview, save) are in "
                            "Edit/Plugins and in the right-click menu of the "
                            "result list.%s" % os.linesep)
            return
        ida_kernwin.msg("Only %d of the %d entries are in Edit/Plugins: the "
                        "Output window above says what IDA answered, and "
                        "report_menu_entries() lists them.%s"
                        % (len(there), ENTRY_COUNT, os.linesep))

    def attach_to_menu_and_toolbar(self):
        """Register the action, its menu entry, and the toolbar.

        The menu half reads both answers, through the same helper the export and
        port actions use: `register_action()` and `attach_action_to_menu()` are
        "``\return`` success" (kernwin.hpp:5645, :5752), and an action that never
        reached a menu is a name nobody can invoke -- the SDK's own
        `register_and_attach_to_menu()` (:5810-5829) checks both and takes the
        action back when the attach fails.  This is the plugin's only menu entry:
        while the answers were thrown away, an IDA that refused either one left
        the entry missing with nothing said (round 89).

        The toolbar half stays cosmetic -- "a colour, a toolbar: the plugin works
        without it" (README, "What the plugin swallows"): `create_toolbar()` and
        `attach_action_to_toolbar()` answer success too (:5675, :5779), and their
        answers are not acted on, for the reason the menus need a record: a
        reload's own toolbar answers ``False`` ("name of toolbar (must be
        unique)", kernwin.hpp:5671) and there is no way to tell that from a
        failure.
        """
        # A previous load (a plugin reload, or an aborted init) may still own
        # the action name; the name is this plugin's own, so what is there is
        # taken down first (the API cannot say who registered a name)
        try:
            ida_compat.unregister_menu_action(self.action_name, self.menu_path)
        except Exception:
            pass
        ok, why = ida_compat.register_menu_action(
            self.action_name, self.menu_label, self.exec_pci_action(self),
            self.menu_path, ida_kernwin.SETMENU_APP, self.act_icon,
            tooltip=self.wanted_name)
        if not ok:
            ida_kernwin.msg("PyClassInformer: the menu entry could not be added "
                            "(%s).%s" % (why, os.linesep))

        # create the toolbar and attach the action to the toolbar (cosmetic)
        ida_kernwin.create_toolbar(self.toolbar_name, self.toolbar_displayed_name)
        ida_kernwin.attach_action_to_toolbar(self.toolbar_name, self.action_name)

        # install ui hook to enable toolbar later
        try:
            self.ph = qtutils.enable_toolbar_t(self.toolbar_name)
        except Exception:
            self.ph = None

    @staticmethod
    class register_icon(ida_kernwin.UI_Hooks):
        def updated_actions(self):
            # update_action_icon() takes the *action name* (not the menu path):
            # the icon of the action can only be set once the actions have been
            # created, which is when this hook fires
            try:
                done = ida_kernwin.update_action_icon(
                    pci_plugin_t.action_name, pci_plugin_t.act_icon)
            except Exception:
                done = False
            if done:
                # unhook this if it's successful
                self.unhook()

    def init(self):
        # From here on the entries belong to *this* load.  IDA collects the
        # object of a previous load at any time -- often right here, while this
        # init() is putting the entries back -- and that object's ``__del__``
        # would take them out again: the user then sees a plugin that is loaded
        # and has no entries at all (round 103).
        _set_entry_owner(False)
        ida_kernwin.msg("############### %s (%s) ###############%s" % (self.wanted_name, self.comment, os.linesep))
        ida_kernwin.msg("%s%s" % (self.help, os.linesep))

        # attach action to menu and toolbar
        try:
            self.attach_to_menu_and_toolbar()
        except Exception as e:
            ida_kernwin.msg("PyClassInformer: could not add the menu/toolbar entries: %s%s"
                            % (e, os.linesep))

        # the two "port the RTTI names" actions register themselves when the
        # module is imported; a failure here must not cost the plugin's other
        # entries
        try:
            _load_export_actions()
            _load_port_actions()
        except Exception as e:
            ida_kernwin.msg("PyClassInformer: could not add the export/port actions: %s%s"
                            % (e, os.linesep))

        # A load can lose entries while it runs: a copy written before the owner
        # record (round 103) removes all seven from its own term()/__del__, and
        # IDA collects that object *while this init() is registering* -- the
        # entries registered before that moment are gone, the ones registered
        # after it survive (the screenshot of round 111 showed exactly three of
        # seven: the three exports).  Every registration here is idempotent, so
        # three passes are cheap and put back whatever is missing -- one pass is
        # not enough, because the teardown can land after it.
        put_back = self.put_the_entries_back()

        # Where the JSON entries are.  A user who was told "there is a menu
        # entry" looked for it in the result window, did not find one, and
        # reported that the entry was missing (round 103) -- so the banner says
        # where it is.  It is said *after* the registration attempts and only
        # for the entries that made it: a copy whose folder was not replaced, or
        # an IDA that refused a name, was told right below the warning that they
        # were not there that the JSON entries were in Edit/Plugins (round 108).
        if put_back:
            still = self.missing_entries()
            if still:
                ida_kernwin.msg("PyClassInformer: %d of the %d entries had been taken "
                                "out while this load was running and %d of them could "
                                "not be put back; the Output window above says what IDA "
                                "answered.%s" % (put_back, ENTRY_COUNT, len(still),
                                                 os.linesep))
            else:
                ida_kernwin.msg("PyClassInformer: %d of the %d entries had been taken "
                                "out while this load was running (the teardown of a copy "
                                "from before round 103 does that); they are back now.%s"
                                % (put_back, ENTRY_COUNT, os.linesep))
        self.say_where_the_entries_are()

        r = self.flags
        self.plugin_mod = pci_plugmod_t()
        _set_entry_owner(self.plugin_mod)
        if g_plugmod_flag:
            r = self.plugin_mod
        return r

    # for old IDA til 7.6
    def run(self, arg):
        self.plugin_mod.run(arg)

    # for old IDA til 7.6
    def term(self):
        # term() may arrive without a successful init() (a failed load, and
        # IDA deletes the plugin object even then)
        plugin_mod = getattr(self, "plugin_mod", None)
        if plugin_mod is not None:
            plugin_mod.term()


class pci_plugmod_t(g_obj):
    toolbar_name = pci_plugin_t.toolbar_name
    menu_path = pci_plugin_t.menu_path
    action_name = pci_plugin_t.action_name
    act_icon = pci_plugin_t.act_icon

    def __del__(self):
        self.term()

    def run(self, arg):
        pci_plugmod_t.run_pci(icon=self.act_icon)

    def term(self):
        """Remove the entries -- unless a newer load owns them now.

        A plugin reload builds the new plugmod before the old one is collected,
        and ``__del__`` then runs *after* the new ``init()`` has registered
        everything: without this check the teardown of the old load would take
        the new load's entries out of the menu, and the plugin would be loaded
        with no entries at all.  That is a real case -- a reload is what an
        update of the plugin files does -- and it is silent, because nothing
        failed (round 103).
        """
        owner = _entry_owner()
        if owner is not None and owner is not self:
            return
        _set_entry_owner(None)
        self.detatch_from_menu_and_toolbar()

    def detatch_from_menu_and_toolbar(self):
        # term() runs on a plugin reload and while IDA shuts down (from
        # __del__), when the UI may already be gone and nothing was
        # registered: every step is guarded so that the cleanup itself never
        # produces an error.
        for step in (
            lambda: ida_kernwin.detach_action_from_toolbar(self.toolbar_name, self.action_name),
            lambda: ida_kernwin.delete_toolbar(self.toolbar_name),
            # through ida_compat, so that the session's *record* goes with the
            # action: it is what tells a reload's ``False`` apart from a real
            # failure, and a record left behind says "still in the menu" about
            # an entry that was just taken out of it (round 103)
            lambda: ida_compat.unregister_menu_action(self.action_name, self.menu_path),
            # the export actions are registered by pci_chooser when it is
            # imported: unloading the plugin must take them away as well
            lambda: _unregister_export_actions(),
            # the same for the two port actions of pci_port
            lambda: _unregister_port_actions(),
        ):
            try:
                step()
            except Exception:
                pass
        if self.act_icon not in (-1, None):
            try:
                ida_kernwin.free_custom_icon(self.act_icon)
            except Exception:
                pass

    @staticmethod
    def run_pci(icon=-1):
        # imported lazily: the config form needs Qt, and importing the plugin
        # must keep working when Qt is not available
        ida_idaapi.require("pyclassinformer.pci_config_form")
        ida_idaapi.require("pyclassinformer.pyclassinformer")
        import pyclassinformer.pci_config_form as pci_config_form
        import pyclassinformer.pyclassinformer as pci_core

        try:
            config = pci_config_form.pci_form_t.show()
        except Exception as e:
            # the dialog needs Qt; without it there is nothing to ask and an
            # exception here would look like a crash of the plugin
            print("[PyClassInformer] Warning: could not show the options ({}). "
                  "Nothing was done.".format(e))
            return
        if config is not None:
            pci_core.run_pci(config=config, icon=icon)
        else:
            print("[PyClassInformer] Canceled")


def PLUGIN_ENTRY():
    return pci_plugin_t()


# install a UI hook to add icon in the plugin menu
try:
    ri = pci_plugin_t.register_icon()
    ri.hook()
except Exception:
    ri = None
