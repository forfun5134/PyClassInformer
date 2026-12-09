import ida_idaapi
import ida_kernwin

import os
import time
import weakref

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


def _put_back_port_actions(only):
    """Register the port actions named in ``only``; nothing else (round 113).

    Not ``_load_port_actions()``: that one ``require()``s the module, and a
    reload re-runs the module's import-time ``register_port_actions()`` -- all
    three, whether or not they were missing, and each one detached and
    registered again.  A repair runs after the load, which has already reloaded
    the module, so a plain import is enough -- and it is what makes the repair
    cost one registration for one lost entry.
    """
    import pyclassinformer.pci_port as pci_port      # loaded by the load itself
    pci_port.register_port_actions(register=True, only=set(only))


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


def _put_back_export_actions(only):
    """Register the export actions named in ``only``; nothing else (round 113).

    The twin of :func:`_put_back_port_actions`, for the same reason: a
    ``require()`` reload would re-register all three through the module's
    import-time call, and a repair is about the one that is gone.
    """
    import pyclassinformer.pci_chooser as pci_chooser   # loaded by the load itself
    pci_chooser.register_export_actions(register=True, only=set(only))


def _load_icon():
    path = os.path.join(script_dir, "pci_icon.png")
    try:
        with open(path, "rb") as f:
            data = f.read()
        return ida_kernwin.load_custom_icon(data=data, format="png")
    except Exception as e:
        # the icon is a nice to have, never let it break the plugin -- and a
        # load that has no icon is something the user can see, so it says which
        # file it wanted and that the entries are there anyway (round 165)
        print("[PyClassInformer] Warning: the icon {} could not be loaded ({}). "
              "The entries are there without it.".format(path, e))
        return -1


#: the number of entries this plugin registers: its own, the three port ones and
#: the three export ones.  ``_menu_entries()`` names them when the modules are
#: importable; this is what the count in the banner and the report is compared
#: with, so a module that will not import is *missing* and not invisible.
ENTRY_COUNT = 7

#: ``(module, exception)`` for each module ``_menu_entries()`` could not import
#: on its last call.  Reset by that call; read by the banner and the report.
_IMPORT_FAILURES = []

#: what the icon hook already complained about: the hook fires on every update,
#: so the warning of round 165 is said once per database (a `SaidOnce` forgets
#: the line when another database is opened)
_ICON_SAID = ida_compat.SaidOnce()


#: the flag each of the seven entries is attached with: ``SETMENU_APP`` -- "add
#: menu item after the specified path" -- is 0x1 (kernwin.hpp:139), read the same
#: way the two modules that own six of the entries read it
MENU_FLAGS = getattr(ida_kernwin, "SETMENU_APP", 0x1)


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
            entries.append((getattr(module, "MENU_PATH", ida_compat.MENU_PATH),
                            label, name))
    return entries


def _file_date(path):
    """The date of a file, for the "which copy is this?" line of the report."""
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(path)))
    except Exception as e:
        return "date not readable: %s" % (e,)


def _version():
    """The plugin's version, or ``""`` when :mod:`pci_report` will not import."""
    try:
        import pyclassinformer.pci_report as pci_report
        return pci_report.PLUGIN_VERSION
    except Exception:
        return ""


def _identity_line():
    """Which copy of the plugin is this, and which IDA -- one line, for a paste.

    Two rounds of diagnosis were spent on a menu that neither this project nor
    its reader could attribute to a copy: the load printed its banner and its
    help, and nothing that said *which file* it had been read from (round 114).
    """
    return "version %s, %s (%s), IDA %s" % (
        _version() or "unknown", os.path.abspath(__file__), _file_date(__file__),
        ida_kernwin.get_kernel_version())


def _answer_word(answer):
    """IDA's answer to one call as one word: ``True``, ``False`` or ``raised``."""
    if answer is None:
        return "raised"
    return "True" if answer else "False"


def _entry_reason(name):
    """Why an entry is not in the menu, in the few words the two answers allow."""
    where = [w for w, _label, n in _menu_entries() if n == name]
    registered, attached = ida_compat.menu_action_state(
        name, where[0] if where else pci_plugin_t.menu_path)
    if not registered:
        return "not registered"
    if not attached:
        return "registered, but not in the menu"
    return "IDA has no action by that name"


def say_what_the_menu_holds():
    """Print what IDA's menus hold *now*, read from Qt, and which labels are out.

    Every other line of this report is a question about the *action name*: the
    record says what this session registered, and ``get_action_label()`` says
    that the name is taken (kernwin.hpp:6235-6240).  Neither is the menu.  A real
    IDA 9.5 answered ``True`` to ``detach_action_from_menu()`` and
    ``attach_action_to_menu()`` for all seven entries (round 115) and still drew
    three of them, so the list of items is read where it exists: in the Qt menus
    (round 116).

    ``qtutils.menus_holding()`` answers ``None`` when there is no Qt to ask
    (idalib, text mode); that is said as "not read", never as "empty".
    """
    entries = _menu_entries()
    answer = getattr(ida_kernwin, _MENU_ANSWER, None)
    if answer is not None:
        ok, why = answer
        print("[PyClassInformer] create_menu() answered %s%s"
              % (ok, "" if not why else " (%s)" % why))
    menus = qtutils.menus_holding(ida_compat.MENU_LABEL)
    if menus is None:
        print("[PyClassInformer] the menu itself cannot be read here (no Qt in "
              "this session), so this report is the record and IDA's answers only")
        return
    if not menus:
        print("[PyClassInformer] no menu of this IDA holds an item starting with "
              "\"PyClassInformer\": the menu has none of the %d entries"
              % len(entries))
        return
    print("[PyClassInformer] what IDA's menus hold now (read from Qt):")
    texts = []
    for title, items in menus:
        print("  %s: %s" % (title or "(a menu without a title)",
                            " | ".join(items) if items else "(no items)"))
        texts.extend(items)
    absent = [(name, label) for _where, label, name in entries if label not in texts]
    print("[PyClassInformer] %d of the %d labels are in a menu text for text%s"
          % (len(entries) - len(absent), len(entries),
             "; the other %d are not: %s"
             % (len(absent), ", ".join("%s (%s)" % pair for pair in absent))
             if absent else ""))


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
    # *which copy* and *which IDA* are the first two things to rule out, and
    # neither is in the record (round 109): the file the module was read from,
    # with its date, and the kernel version.  The same line is printed at load
    # time now (round 114), so a screenshot of the Output window answers it.
    version = _version()
    print("[PyClassInformer]%s, loaded from %s"
          % (" " + version if version else "", os.path.abspath(dirpath)))
    print("[PyClassInformer] %s" % _identity_line())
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
        # missing from the *PyClassInformer* menu, so the sentence is not said
        # (round 108; the menu is the plugin's own since round 116)
        print("[PyClassInformer] the JSON entries are also in the right-click "
              "menu of the result list; the JSON import needs a database that is "
              "open")
    say_what_the_menu_holds()


def repair_menu():
    """Put the menu entries back *now*, from the console, and say what happened.

        import pyclassinformer_plugin as plugin; plugin.repair_menu()

    The load repairs what it can see (round 111) and the watch looks again for
    ten seconds (round 112), but a session can still be left with a menu that
    lost an entry later -- a copy of the plugin that keeps taking them out, an
    IDA that let go of them after the watch had stopped looking.  This is the
    same repair, on demand, with the answers printed: which entries were not
    there, which came back, and which are still out with the reason the two
    questions give (round 114).

    It answers about *this session's* plugin object, the one the load
    remembered, so it works on a session that has been running for hours.
    """
    entry = getattr(ida_kernwin, _PLUGIN_OBJECT, None)
    if entry is None:
        print("[PyClassInformer] no load of this plugin has registered anything in "
              "this session, so there is nothing to repair -- is PyClassInformer in "
              "Edit > Plugins at all?")
        return
    print("[PyClassInformer] %s" % _identity_line())
    missing = entry.missing_entries()
    not_drawn, state = entry.entries_not_drawn()
    if not missing and not not_drawn:
        print("[PyClassInformer] all %d entries are in the %s menu; nothing to "
              "repair." % (ENTRY_COUNT, ida_compat.MENU_LABEL))
    elif missing:
        entry.put_the_entries_back()
        still = entry.missing_entries()
        print("[PyClassInformer] %d of the %d entries were not in the %s menu; %d "
              "are back now."
              % (len(missing), ENTRY_COUNT, ida_compat.MENU_LABEL,
                 len(missing) - len(still)))
        if still:
            print("[PyClassInformer] still missing: %s"
                  % ", ".join("%s (%s)" % (name, _entry_reason(name))
                              for name in still))
            print("[PyClassInformer] paste report_menu_entries() with this: the "
                  "reason of each one is either IDA's answer or what this session "
                  "recorded")
    # Nothing above can see an item IDA stopped *drawing*: the name is still
    # taken, the record still says attached, and the entry is not in the menu
    # (round 115).  Round 128 reads the menus instead of writing them blind, so
    # the entries that are drawn where they belong are left alone; only a
    # session without Qt still writes all seven.
    if state == "no qt":
        print("[PyClassInformer] whether an item is drawn cannot be asked of the "
              "action API (only whether its name is taken), and there is no Qt "
              "here to read the menu, so each of the seven is detached from the "
              "menu and attached again now:")
        entry.say_the_entries_were_attached_again(entry.attach_the_entries_again())
    else:
        # asked again: a repair above may have put an entry back, and the
        # question of this pass is what IDA is *not* drawing now
        not_drawn, state = entry.entries_not_drawn()
        entry.say_the_entries_were_attached_again(
            entry.attach_the_entries_again(not_drawn), state)
    # ... and the menu itself is read afterwards: it is the only place the
    # question "is the item there" has an answer at all (round 116)
    say_what_the_menu_holds()


#: the owner of the entries, hung off ``ida_kernwin`` for the reason
#: ``ida_compat._REGISTRY`` is (round 89): a reload re-executes this module, and
#: a module-level name would come back empty while the entries are still in the
#: menu.  ``False`` means "a load is in progress": see :func:`_entry_owner`.
_OWNER = "_pyclassinformer_entry_owner"

#: what ``create_menu()`` answered, hung off ``ida_kernwin`` for the reason
#: ``_OWNER`` and ``_PLUGIN_OBJECT`` are (round 117)
_MENU_ANSWER = "_pyclassinformer_menu_answer"

#: the plugin object of the last load, hung off ``ida_kernwin`` for the reason
#: ``_OWNER`` is: a console call has to reach the object of a session that is
#: already running, and a reload replaces the module that made it (round 114)
_PLUGIN_OBJECT = "_pyclassinformer_plugin_object"


def _entry_owner():
    """The plugmod that owns the menu entries, ``False`` mid-load, or ``None``."""
    return getattr(ida_kernwin, _OWNER, None)


def _set_entry_owner(value):
    setattr(ida_kernwin, _OWNER, value)


#: the watch below, hung off ``ida_kernwin`` for the reason ``_OWNER`` is -- and
#: because that is the one place where a *later* copy of this module can find
#: the timer an earlier one started, and stop it.
_WATCH = "_pyclassinformer_entry_watch"
#: how often the watch looks, in milliseconds -- ``register_timer()``'s
#: ``interval_ms`` (kernwin.hpp:5580)
WATCH_INTERVAL_MS = 1000
#: how many times it looks.  What it waits for is one event -- IDA collecting
#: the plugin object of an older copy -- and a load is over long before ten
#: seconds are up.
WATCH_LOOKS = 10
#: the clause that says *when* the entries of the watch went (round 112); the
#: sentence itself is ``say_what_was_missing()``'s, shared with ``init()``
WATCH_WHEN = "were taken out after this load finished"


class _entry_watch_t(object):
    """A timer that looks at the menu again, once a second, for a few seconds.

    Why a timer at all (round 112): the teardown of a copy written before round
    103 lands *when IDA collects that object*, and nothing says when that is.
    If it is after ``init()`` has returned, the repair at the end of ``init()``
    has already run -- and the entries go away afterwards, silently.  A timer
    is IDA's own answer to "do this a little later": ``register_timer(interval,
    callback)``, whose "callback is executed in the context of the main thread"
    and which the callback unregisters by returning ``-1``
    (kernwin.hpp:5575-5592).  It is GUI-only -- "in headless builds
    (idalib/idat) registration fails and nullptr is returned" (:5576) -- so a
    ``None`` timer is a text-mode IDA and not a failure.  The pattern is the
    SDK's own (``plugins/idapython/examples/ui/register_timer.py``: "No need to
    unregister the timer.  It will unregister itself in the callback when it
    returns -1"), and an exception in the callback is caught by IDAPython, which
    prints "Exception in timer callback. This timer will be unregistered."
    (``pywraps/py_kernwin.hpp:54``) and stops the timer -- so it is caught here
    first, where the sentence can say *what* failed.
    """

    def __init__(self, plugin, looks=WATCH_LOOKS):
        # a *weak* reference: the watch is kept alive by IDA (the timer holds
        # its callback), so a strong one here would keep the plugin object of a
        # finished load alive, and would make a reference cycle that the garbage
        # collector can break at any moment -- with that load's ``__del__``
        # running ``term()`` afterwards, on a menu that now belongs to a newer
        # load
        self.plugin = weakref.ref(plugin)
        self.looks = looks
        self.timer = None

    def start(self):
        """Register the timer; ``False`` when this IDA has no timers (text mode).

        Stopping a timer an earlier load left up is ``init()``'s business, not
        this method's: every load stops it, including the one that starts no
        watch at all (a module that did not import).
        """
        self.timer = ida_kernwin.register_timer(WATCH_INTERVAL_MS, self)
        if self.timer is None:
            return False
        setattr(ida_kernwin, _WATCH, self)
        return True

    def stop(self):
        """Stop the timer from outside (a teardown), and unregister it."""
        timer, self.timer = self.timer, None
        if timer is not None:
            ida_kernwin.unregister_timer(timer)
        if getattr(ida_kernwin, _WATCH, None) is self:
            setattr(ida_kernwin, _WATCH, None)

    def forget(self):
        """Drop the timer without asking IDA: its callback answered ``-1``."""
        self.timer = None
        if getattr(ida_kernwin, _WATCH, None) is self:
            setattr(ida_kernwin, _WATCH, None)

    def __call__(self):
        """One tick; ``-1`` unregisters the timer, an interval keeps it up."""
        try:
            return self.tick()
        except Exception as e:
            self.forget()
            ida_kernwin.msg("PyClassInformer: the watch of the menu entries stopped "
                            "(%s: %s); report_menu_entries() says what is there.%s"
                            % (type(e).__name__, e, os.linesep))
            return -1

    def tick(self):
        """Look once: repair what is missing, say it, and answer the interval."""
        self.looks -= 1
        plugin = self.plugin()
        owner = None if plugin is None else getattr(plugin, "plugin_mod", None)
        if plugin is None or owner is None or _entry_owner() is not owner:
            # this load does not own the entries any more -- a newer copy does,
            # or the plugin was unloaded while this tick was pending.  Putting
            # them back then would re-create entries for a plugin the user has
            # just removed.
            self.forget()
            return -1
        out = len(plugin.missing_entries())
        if out:
            plugin.put_the_entries_back()
            plugin.say_what_was_missing(out, WATCH_WHEN)
            if plugin.missing_entries():
                # an entry IDA will not give back will not come back on the
                # tenth look either, and repeating the sentence is only noise
                self.forget()
                return -1
        if self.looks <= 0:
            self.forget()
            return -1
        return WATCH_INTERVAL_MS


def _stop_the_watch():
    """Stop the timer a previous copy of this module left running, if any."""
    watch = getattr(ida_kernwin, _WATCH, None)
    if watch is not None:
        try:
            watch.stop()
        except Exception as e:
            # the timer goes on calling into a copy of the plugin that is no
            # longer the loaded one: a line, not a silence (round 165)
            print("[PyClassInformer] Warning: the timer of a previous load could "
                  "not be stopped ({}). It keeps calling what it was left with."
                  .format(e))


class pci_plugin_t(ida_idaapi.plugin_t):
    flags = g_flags
    comment = "Yet Another RTTI Parser"
    wanted_name = "PyClassInformer"
    wanted_hotkey = "Alt-Shift-L"
    help = "Press '" + wanted_hotkey + "' to display the " + wanted_name + " result."

    toolbar_displayed_name = wanted_name
    toolbar_name = toolbar_displayed_name + 'Toolbar'

    action_name = "pyclassinformer:execute"
    #: the menu of round 116: this plugin's own, created with ``create_menu()``.
    #: It used to be ``Edit/Plugins/``, which IDA documents as not to be changed
    #: (kernwin.hpp:5739-5741) -- and a real IDA 9.5 answered "success" to every
    #: attach there while drawing three of the seven entries.
    menu_path = ida_compat.MENU_PATH
    #: the text of the menu entry.  ``comment`` is what IDA's plugin list calls
    #: this plugin; in the *PyClassInformer* menu the entry is grouped with the
    #: six JSON and export ones under the name a person looks for (round 104) --
    #: a menu entry called "Yet Another RTTI Parser" is one nobody scanning for
    #: "PyClassInformer" finds.  A real IDA 9.5 draws them in exactly that
    #: shape (docs/real-ida-checks.md 9.78).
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
        """Which of the seven are not in the menu -- asked of IDA, not only of us.

        The session's record is not enough (round 112).  A copy of the plugin
        written before the owner record (round 103) takes the entries down with
        ``ida_kernwin.detach_action_from_menu()`` and
        ``ida_kernwin.unregister_action()``, which the record never hears
        about: it goes on saying "attached" about a name IDA no longer has, so a
        repair that asked the record found nothing to repair and said nothing --
        the three entries of the round-111 screenshot, with no line about them.
        ``ida_compat.entry_is_there()`` asks both.
        """
        return [name for where, _label, name in _menu_entries()
                if not ida_compat.entry_is_there(name, where)]

    def entries_not_drawn(self):
        """``(names, state)``: the entries whose label no menu of this IDA draws.

        The third question, and the only one that is about what the user sees.
        ``menu_action_state()`` answers the record (round 103) and
        ``action_label_in_ida()`` answers whether the *name* is taken; neither
        says whether an item is drawn.  ``qtutils.menus_holding()`` reads the
        menus themselves, which is where a label either is or is not (round 116).

        ``state`` is what was asked and could not be answered, so that the
        caller never reads "nothing is missing" out of "nothing was read":

        * ``"read"`` -- a menu of this IDA holds a label of this plugin, and its
          items are known.  A label that is not among them is not drawn;
        * ``"no menu"`` -- this IDA has no menu holding any label of this plugin:
          the menu itself is gone (a teardown that ran, a repair after an
          unload), and ``make_the_menu()`` is what puts it back.  Every entry
          is reported, because none of them is drawn;
        * ``"no qt"`` -- idalib, text mode: nothing is known, and ``names`` is
          empty.  The caller keeps the round-115 behaviour of writing the menu
          again instead of pretending to know.
        """
        entries = _menu_entries()
        menus = qtutils.menus_holding(ida_compat.MENU_LABEL)
        if menus is None:
            return set(), "no qt"
        if not menus:
            return {name for _where, _label, name in entries}, "no menu"
        texts = [text for _title, items in menus for text in items]
        return {name for _where, label, name in entries if label not in texts}, "read"

    def put_the_entries_back(self, attempts=3):
        """Put back what is not in the menu by now; how many were out.

        Two things make this cheap enough to run on every load (round 113).  It
        asks *the missing names only* -- the steps it uses take an ``only`` set
        and do not reload the modules, whose import-time registration would
        register all of their entries again -- so an entry that is already in
        the menu is not taken down and registered again behind the user's eyes.
        And it stops as soon as nothing is missing: a pass that leaves the same
        count as it found did not help, and a second one will not either.
        (Round 111's version ran all three passes whenever anything was missing
        at all: measured on one lost entry, three calls of each of the three
        steps and 38 `detach_action_from_menu()` calls -- every entry, three
        times.)

        A failure in one step is said once, does not stop the other steps, and
        does not stop the next pass either: the step whose import or registration
        raised may be the very one the other pass needs.
        """
        out = self.missing_entries()           # asked of IDA as well (round 112)
        remaining = set(out)
        said = set()
        for _attempt in range(attempts):
            if not remaining:
                break
            for step in (self.attach_to_menu_and_toolbar, _put_back_export_actions,
                         _put_back_port_actions):
                try:
                    step(remaining)
                except Exception as e:
                    key = (getattr(step, "__name__", "?"), type(e).__name__, str(e))
                    if key in said:
                        continue
                    said.add(key)
                    ida_kernwin.msg("PyClassInformer: could not put the entries back "
                                    "(%s: %s).%s" % (type(e).__name__, e, os.linesep))
            now = set(self.missing_entries())
            if len(now) >= len(remaining):
                break                          # this pass did not help
            remaining = now
        return len(out)

    def say_what_was_missing(self, out, when):
        """Say how many entries were out, and whether they came back.

        ``out`` is the count ``put_the_entries_back()`` found missing, and
        ``when`` the clause that says when they went -- "had been taken out
        while this load was running" at the end of ``init()``, "were taken out
        after this load finished" for the watch that looks again a second at a
        time.  One sentence, so the two cases cannot drift apart, and the count
        that is said is the count *still* missing: a repair that worked only in
        part is not reported as a success (rounds 110-112).
        """
        if not out:
            return
        still = self.missing_entries()
        if still:
            ida_kernwin.msg("PyClassInformer: %d of the %d entries %s and %d of them "
                            "could not be put back; the Output window above says what "
                            "IDA answered.%s" % (out, ENTRY_COUNT, when, len(still),
                                                 os.linesep))
        else:
            ida_kernwin.msg("PyClassInformer: %d of the %d entries %s (the teardown of "
                            "a copy from before round 103 does that); they are back "
                            "now.%s" % (out, ENTRY_COUNT, when, os.linesep))

    def say_where_the_entries_are(self):
        """The banner of round 103, for the entries that are actually there.

        ``_menu_entries()`` is the list of seven; ``menu_action_state()`` is the
        record of what this session registered and attached.  When all seven are
        in, the sentence names the JSON ones and the right-click menu; when they
        are not, the count says so and points at the Output window and at
        ``report_menu_entries()``, instead of claiming what is missing.
        """
        entries = _menu_entries()
        # the same question the repair asks (``entry_is_there()``): a banner that
        # counted a name the record remembers but IDA has lost would claim an
        # entry that is not in the menu -- which is what round 108 was about
        there = [name for where, _label, name in entries
                 if ida_compat.entry_is_there(name, where)]
        if not _IMPORT_FAILURES and len(there) == ENTRY_COUNT:
            ida_kernwin.msg("The JSON entries (import, preview, save) are in the "
                            "%s menu and in the right-click menu of the result "
                            "list.%s" % (ida_compat.MENU_LABEL, os.linesep))
            return
        missing = [(where, name) for where, _label, name in entries
                   if not ida_compat.entry_is_there(name, where)]
        ida_kernwin.msg("Only %d of the %d entries are in the %s menu: %s. The "
                        "Output window above says what IDA answered; "
                        "report_menu_entries() lists them.%s"
                        % (len(there), ENTRY_COUNT, ida_compat.MENU_LABEL,
                           ", ".join("%s (%s)" % (name, _entry_reason(name))
                                     for _where, name in missing), os.linesep))

    def attach_the_entries_again(self, only=None):
        """Take each entry out of the menu and put it back (round 115).

        ``only`` is the set of names to write again (round 128): the entries
        ``entries_not_drawn()`` found, so that an entry that is drawn where it
        belongs is not moved in a menu the user may be looking at.  ``None`` is
        every entry, which is what a session without Qt still needs -- nothing
        there can say which one is missing.

        ``[(name, detached, attached, note)]``: each answer is ``True``,
        ``False``, or ``None`` for a call that raised, and ``note`` says why an
        entry was not attempted at all.

        The state that matters here cannot be *read*.  No call answers whether an
        action is in a menu -- ``get_action_label()`` says only that the name is
        taken (kernwin.hpp:6235-6240) -- and a real IDA 9.5 answered ``True`` to
        ``register_action()`` and ``attach_action_to_menu()`` for all seven,
        answered a label for all seven, and still showed three of them in
        *Edit/Plugins* (the paste of round 114).  So the menu is written again:
        detach, then attach, which is the one operation that can put back an item
        IDA stopped drawing, and every answer is kept so the refused one can be
        named.

        A name IDA has no action for is not attempted -- ``attach_action_to_menu()``
        takes an action *name* (kernwin.hpp:5752), and the record of what this
        session did is not an action IDA has.
        """
        # the menu has to be there before anything is attached into it, and a
        # session that lost it (a teardown that ran, a repair after an unload)
        # must not lose the entries with it (round 116)
        pci_plugin_t.make_the_menu()
        answers = []
        for where, _label, name in _menu_entries():
            if only is not None and name not in only:
                continue
            if ida_compat.action_label_in_ida(name) is None:
                answers.append((name, None, None, "no action by that name"))
                continue
            detached, attached = ida_compat.attach_to_menu_again(
                name, where, MENU_FLAGS)
            answers.append((name, detached, attached, ""))
        return answers

    def say_the_entries_were_attached_again(self, answers, state="no qt"):
        """Say what the answers were, in the words of the state that asked.

        Four success sentences, one for each answer the menus gave, and one
        refusal sentence shared by all of them: a refused attach is named with
        both answers, because which of the two calls a real IDA refuses is the
        thing nobody has measured yet (``docs/real-ida-checks.md`` row 9.75).

        * ``state == "read"`` and nothing to write: the menus were read and
          every label is drawn -- nothing was moved (round 128);
        * ``state == "read"`` with answers: those labels were not drawn, and
          each was written again;
        * ``state == "no menu"``: no menu of this IDA held an entry of this
          plugin, the menu was made again, and the seven were attached into it;
        * ``state == "no qt"``: the round-115 pass over all seven, blind, because
          a session without Qt cannot read a menu.
        """
        refused = [answer for answer in answers if not answer[2]]
        if refused:
            ida_kernwin.msg(
                "[PyClassInformer] the attach answered False for %d of the %d "
                "entries: %s.%s"
                % (len(refused), len(answers),
                   ", ".join("%s (%s)" % (name, note or "detach %s, attach %s"
                                          % (_answer_word(detached),
                                             _answer_word(attached)))
                             for name, detached, attached, note in refused),
                   os.linesep))
            return
        if state == "read" and not answers:
            ida_kernwin.msg(
                "[PyClassInformer] all %d labels are in the menu IDA draws: no "
                "entry was taken out or put back.%s"
                % (ENTRY_COUNT, os.linesep))
            return
        if state == "no menu":
            ida_kernwin.msg(
                "[PyClassInformer] no menu of this IDA held an entry of this "
                "plugin, so the menu was made again and the %d entries were "
                "detached from it and attached: IDA answered True for every "
                "one.%s" % (len(answers), os.linesep))
            return
        if state == "read":
            ida_kernwin.msg(
                "[PyClassInformer] %d of the %d labels were not in the menu IDA "
                "draws (%s); each was detached from the menu and attached again: "
                "IDA answered True for every one.%s"
                % (len(answers), ENTRY_COUNT,
                   ", ".join(answer[0] for answer in answers), os.linesep))
            return
        ida_kernwin.msg(
            "[PyClassInformer] the %d entries were detached from the menu and "
            "attached again: IDA answered True for every one.%s"
            % (len(answers), os.linesep))

    @staticmethod
    def make_the_menu():
        """Create the menu the seven entries go into (round 116).

        Every path that registers an entry calls this first: a repair of one
        entry needs the menu as much as a load does, and ``create_menu()``
        answers ``False`` for a menu that is already there, which is the normal
        answer on a reload (the name "must be unique", kernwin.hpp:5716).
        """
        ok, why = ida_compat.create_the_menu()
        #: which answer ``create_menu()`` gave, for the session: a ``False`` on a
        #: fresh start is not the reload it is meant to be, and that is exactly
        #: the thing the Qt block of the report has to be read with (round 117)
        try:
            # the *first* answer of the session: the later calls answer ``False``
            # because the menu this load just made is there, which says nothing
            if getattr(ida_kernwin, _MENU_ANSWER, None) is None:
                setattr(ida_kernwin, _MENU_ANSWER, (bool(ok), why))
        except Exception as e:
            # the record is what the report quotes; without it the report has
            # one line less, and this says which (round 165)
            ida_kernwin.msg("PyClassInformer: the answer of create_menu() could "
                            "not be recorded (%s); the report will not say which "
                            "answer it gave.%s" % (e, os.linesep))
        if not ok and why:
            ida_kernwin.msg("PyClassInformer: the menu could not be created (%s); "
                            "the entries have nowhere to go.%s" % (why, os.linesep))
        return ok

    def attach_to_menu_and_toolbar(self, only=()):
        """Register the action, its menu entry, and the toolbar.

        ``only`` is the set of names a repair wants put back (round 113): empty
        means "register it, this is a load"; otherwise this entry is skipped
        when it is not in the set, so a repair never takes down an entry that is
        already in the menu.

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
        if only and self.action_name not in only:
            return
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
        except Exception as e:
            self.ph = None
            ida_kernwin.msg("PyClassInformer: the toolbar hook could not be "
                            "installed (%s); the button in the toolbar stays "
                            "greyed out.%s" % (e, os.linesep))

    @staticmethod
    class register_icon(ida_kernwin.UI_Hooks):
        def updated_actions(self):
            # update_action_icon() takes the *action name* (not the menu path):
            # the icon of the action can only be set once the actions have been
            # created, which is when this hook fires
            try:
                done = ida_kernwin.update_action_icon(
                    pci_plugin_t.action_name, pci_plugin_t.act_icon)
            except Exception as e:
                done = False
                # this hook fires on every update, so the line is said once per
                # database (round 165); the hook stays, so a later update can
                # still set the icon
                if "icon" not in _ICON_SAID:
                    _ICON_SAID.add("icon")
                    print("[PyClassInformer] Warning: the icon of the action {} "
                          "could not be set ({}). The hook stays and tries "
                          "again.".format(pci_plugin_t.action_name, e))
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
        #: the plugin object of this load, so a console call can repair the menu
        #: of a session that is already running (`repair_menu()`, round 114)
        setattr(ida_kernwin, _PLUGIN_OBJECT, self)
        # ``False`` says "a load is in progress", and every reader of the record
        # treats it as hands off (round 129): the teardown of an older load
        # returns, and a repair waits for the load to finish.  A load that raises
        # anywhere below would leave that ``False`` behind for the rest of the
        # session -- a record that says a load is running when none is -- so the
        # rest of the load is one call whose failure is repaired and re-raised.
        try:
            return self.finish_the_load()
        except Exception as e:
            self.the_load_stopped(e)
            raise

    def finish_the_load(self):
        """The rest of ``init()``: register, repair, say, and take the entries.

        It is a method of its own so that a failure anywhere in it can be
        repaired in one place (round 129) -- the record has to be consistent
        whether the load reached the end or not, and one ``try`` around sixty
        lines says that better than sixty lines inside a ``try``.
        """
        # the menu has to exist before anything is attached into it (round 116)
        self.make_the_menu()
        ida_kernwin.msg("############### %s (%s) ###############%s" % (self.wanted_name, self.comment, os.linesep))
        ida_kernwin.msg("[PyClassInformer] %s%s" % (_identity_line(), os.linesep))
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
        #
        # What counts as missing is asked of IDA, not of the record (round 112):
        # the copy that did this wrote before round 103, so it called
        # ida_kernwin directly and the record still says "attached".  (A module
        # that never imported cannot be reported by this: its entries have no
        # name to ask about, which is why the banner counts against the seven
        # instead of against what it could name -- round 108.)
        put_back = self.put_the_entries_back()

        # Where the JSON entries are.  A user who was told "there is a menu
        # entry" looked for it in the result window, did not find one, and
        # reported that the entry was missing (round 103) -- so the banner says
        # where it is.  It is said *after* the registration attempts and only
        # for the entries that made it: a copy whose folder was not replaced, or
        # an IDA that refused a name, is told right below the warning that they
        # were not there that the JSON entries are in the *PyClassInformer* menu
        # (round 108; that menu since round 116).
        self.say_what_was_missing(put_back,
                                  "had been taken out while this load was running")
        # Round 115: every call above answers "success", and a real IDA answered
        # True for all seven entries, had a label for all seven, and still showed
        # three of them (the paste of round 114).  Whether a menu *item* is drawn
        # cannot be asked, so the menu is written again -- detach, attach -- and
        # the answers are said when one of them is refused.  It runs before the
        # banner, so the banner counts what IDA has *after* this.
        # ... and with the menus read (round 128), only the entries IDA is not
        # drawing are written again: a load that finds all seven drawn touches
        # the menu not at all, and a load in a session without Qt keeps the
        # round-115 pass over all of them, because nothing there can say which.
        not_drawn, state = self.entries_not_drawn()
        self.say_the_entries_were_attached_again(
            self.attach_the_entries_again(None if state == "no qt" else not_drawn),
            state)
        # ... and what the menus actually hold, read from Qt: the one thing the
        # answers above cannot say (round 117)
        say_what_the_menu_holds()
        self.say_where_the_entries_are()

        r = self.flags
        self.plugin_mod = pci_plugmod_t()
        _set_entry_owner(self.plugin_mod)
        _stop_the_watch()      # this load starts with no watch of an earlier one
        # ``put_the_entries_back()`` named the entries (``_menu_entries()``), so a
        # module that will not import is in ``_IMPORT_FAILURES`` by now.  Its
        # entries were never registered, and watching for them to come back
        # would be watching for something no load ever put in.
        _menu_entries()
        if not _IMPORT_FAILURES:
            # A teardown can also land *after* this init() has returned: then the
            # repair above has already run and nothing would ever say it.  Ten
            # looks, a second apart, is the cheap answer to "when IDA collects
            # the old object, nobody knows" (round 112).  A text-mode IDA has no
            # timers (:5576) and simply does not get the second chance.
            self.watch = _entry_watch_t(self)
            self.watch.start()
        if g_plugmod_flag:
            r = self.plugin_mod
        return r

    def the_load_stopped(self, error):
        """Put the record back in the state a session has between loads.

        ``_OWNER`` is ``False`` while a load is in progress, and that value is
        "hands off" to every other reader: the teardown of an older load returns
        without taking anything down, and a repair waits.  A load that raises
        would leave it there for the rest of the session, so it is set back to
        ``None`` -- the state a session has after an unload -- and the watch, if
        this load had already started one, is stopped.

        The plugin object stays: ``repair_menu()`` reaches this load through it,
        and this object can still repair the menu (``put_the_entries_back()``
        needs no ``plugin_mod``).  The entries the failed load registered are
        left where they are -- they have the names the next load registers, and
        taking them down here could take down the entries of a session that is
        still using them.

        The exception is re-raised: IDA's own report is the traceback, and this
        line is what says what state the menu was left in.
        """
        _set_entry_owner(None)
        _stop_the_watch()
        ida_kernwin.msg(
            "[PyClassInformer] the load did not finish (%s: %s): no load owns "
            "the entries now, so a teardown and repair_menu() still work.%s"
            % (type(error).__name__, error, os.linesep))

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
        # a destructor must not raise: this one runs while IDA shuts down, when
        # `ida_kernwin` itself may already be on its way out (round 113)
        try:
            self.term()
        except Exception:
            pass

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
        # A teardown happens once.  It *arrives* twice, though: IDA calls
        # ``pci_plugin_t.term()``, and ``pci_plugmod_t.__del__`` calls this one
        # when the object is collected -- and a collection can land long after
        # the load is over, when the entries that are in the menu are a newer
        # load's (round 112).
        if getattr(self, "_torn_down", False):
            return
        self._torn_down = True
        owner = _entry_owner()
        if owner is not None and owner is not self:
            return
        _set_entry_owner(None)
        # the watch looks at *these* entries; it outlives a load by up to ten
        # seconds, which is exactly long enough to put back entries of a plugin
        # that has just been unloaded (round 112)
        _stop_the_watch()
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
            # ... and the menu itself, which this plugin made: a menu left
            # behind would list entries that are gone (round 116)
            lambda: ida_compat.delete_the_menu(),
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
            if getattr(config, "remember", True):
                # the answers of this dialog are the defaults of the next one;
                # a file that cannot be written says so and the run goes on
                import pyclassinformer.pci_config as pci_config
                pci_config.save(config)
            pci_core.run_pci(config=config, icon=icon)
        else:
            print("[PyClassInformer] Canceled")


def PLUGIN_ENTRY():
    return pci_plugin_t()


# install a UI hook to add icon in the plugin menu
try:
    ri = pci_plugin_t.register_icon()
    ri.hook()
except Exception as e:
    ri = None
    print("[PyClassInformer] Warning: the hook that gives the action its icon "
          "could not be installed ({}). The menu entry has no icon.".format(e))
