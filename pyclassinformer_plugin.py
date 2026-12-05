import ida_idaapi
import ida_kernwin

import os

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
    """Register the "Export RTTI report ..." actions of pci_chooser again."""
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
            self.action_name, self.comment, self.exec_pci_action(self),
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

        r = self.flags
        self.plugin_mod = pci_plugmod_t()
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
        self.detatch_from_menu_and_toolbar()

    def detatch_from_menu_and_toolbar(self):
        # term() runs on a plugin reload and while IDA shuts down (from
        # __del__), when the UI may already be gone and nothing was
        # registered: every step is guarded so that the cleanup itself never
        # produces an error.
        for step in (
            lambda: ida_kernwin.detach_action_from_toolbar(self.toolbar_name, self.action_name),
            lambda: ida_kernwin.delete_toolbar(self.toolbar_name),
            lambda: ida_kernwin.detach_action_from_menu(self.menu_path, self.action_name),
            lambda: ida_kernwin.unregister_action(self.action_name),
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
