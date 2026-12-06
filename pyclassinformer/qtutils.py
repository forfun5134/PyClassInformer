"""Qt helpers that work with both PyQt5 (IDA <= 9.1) and PySide6 (IDA >= 9.2).

IDA 9.5 ships Qt 6.12/PySide6, IDA 9.2 introduced PySide6, and older versions
use PyQt5.  Every helper here degrades gracefully (returns None/False) when Qt
is not available at all, which is the case for idalib / text mode sessions.
"""

import ida_idaapi
import ida_kernwin
import ida_pro

try:
    ModuleNotFoundError
except NameError:
    ModuleNotFoundError = ImportError


def ida_sdk_version():
    """Return the SDK version of the running IDA (950 for IDA 9.5), or 0.

    The rule lives in :func:`pyclassinformer.ida_compat.get_sdk_version`: the
    ``pro.h`` macro is exported as ``ida_pro.IDA_SDK_VERSION`` (and only as a
    second chance from ``ida_idaapi``).  The same order is used here as a last
    resort for embeddings where ``ida_compat`` cannot be imported -- asking
    ``ida_idaapi`` alone would always answer 0, because no IDA exports the
    constant there.
    """
    try:
        import pyclassinformer.ida_compat as ida_compat
        return ida_compat.get_sdk_version()
    except Exception:
        pass
    for module in (ida_pro, ida_idaapi):
        try:
            version = int(getattr(module, "IDA_SDK_VERSION", 0) or 0)
        except (TypeError, ValueError):
            continue
        if version > 0:
            return version
    return 0


def _import_pyqt5():
    from sip import wrapinstance
    from PyQt5 import QtCore, QtWidgets, QtGui
    return ("pyqt5", QtCore, QtWidgets, QtGui, wrapinstance)


def _import_pyside6():
    from shiboken6 import wrapInstance as wrapinstance
    from PySide6 import QtCore, QtWidgets, QtGui
    return ("pyside6", QtCore, QtWidgets, QtGui, wrapinstance)


def _import_qt():
    """Return ``(binding, QtCore, QtWidgets, QtGui, wrapinstance)`` or None.

    The binding that matches the Qt version IDA itself was built with has to be
    used: wrapping an IDA widget with the wrong binding produces a broken
    object.  IDA 9.2 introduced PySide6 (and 9.5 ships Qt 6.12), older versions
    use PyQt5, so the IDA version decides which one is tried first.  The other
    one is only used as a fallback when the preferred binding is unavailable.
    """
    loaders = [_import_pyside6, _import_pyqt5]
    if ida_sdk_version() < 920:
        loaders.reverse()
    for loader in loaders:
        try:
            return loader()
        except ImportError:
            continue
    return None


def can_use_qt():
    return _import_qt() is not None


def get_qver():
    qt = _import_qt()
    if qt is None:
        return (0, 0)
    v = qt[1].qVersion()
    parts = [int(x) for x in v.split(".")]
    while len(parts) < 2:
        parts.append(0)
    return parts[0], parts[1]


def get_widget(w, widget_types=None, title=None, max_try=100):
    """Walk up the parent chain of ``w`` looking for a widget of interest."""
    qt = _import_qt()
    if qt is None or w is None:
        return None
    _, _, QtWidgets, _, wrapinstance = qt

    if widget_types is None:
        widget_types = set([QtWidgets.QWidget, QtWidgets.QSplitter])

    widget = wrapinstance(int(w), QtWidgets.QWidget)
    i = 0
    while i < max_try and widget and type(widget) != QtWidgets.QMainWindow:
        if type(widget) in widget_types:
            if title is None or title == widget.windowTitle():
                return widget
        widget = widget.parent()
        i += 1
    return None


def get_qmain_window(w, max_try=100):
    qt = _import_qt()
    if qt is None or w is None:
        return None
    _, _, QtWidgets, _, wrapinstance = qt

    widget = wrapinstance(int(w), QtWidgets.QWidget)
    i = 0
    while i < max_try and widget:
        if type(widget) == QtWidgets.QMainWindow:
            return widget
        widget = widget.parent()
        i += 1
    return None


def menus_holding(prefix):
    """``[(title, [item text])]`` of every Qt menu that holds an item starting
    with ``prefix``; ``None`` when Qt cannot be asked.

    This is the only place the question "is this menu entry *there*" can be
    answered at all.  IDA's action API answers the *name* and nothing else --
    ``get_action_label()`` says only that the name is taken (kernwin.hpp:6235-6240),
    and ``attach_action_to_menu()`` answers "success" (:5752, the declaration is
    :5754) -- while a real IDA 9.5 answered ``True`` to all fourteen calls of
    round 115 and still showed three of the seven entries in *Edit > Plugins*.
    A menu is a Qt object, and its ``actions()`` are readable, so the entries IDA
    actually draws are read here instead of guessed at (round 116).

    The walk goes over ``allWidgets()``, not over the menu bar: a submenu is a
    ``QMenu`` of its own, and looking for the menu that *holds* one of the texts
    needs no knowledge of IDA's menu titles (which are different in every
    language and different in every IDA that renames them).  Two wrappers of one
    C++ menu are de-duplicated by their title and their texts.

    ``None`` is "no Qt" (idalib, text mode): the caller has to say that the menu
    was not read rather than that it holds nothing.
    """
    menus = _menus()
    if menus is None:
        return None
    found, seen = [], set()
    for menu in menus:
        try:
            texts = [action.text() for action in menu.actions()]
        except Exception:
            continue
        texts = [text for text in texts if text]
        try:
            title = menu.title()
        except Exception:
            title = ""
        # a menu that is *ours* is returned even when it holds nothing yet: the
        # difference between "the menu is there and empty" and "the menu was
        # never made" is the whole question of round 116-117, and a filter on
        # the items alone cannot tell them apart
        if not any(text.startswith(prefix) for text in texts) \
                and not (title or "").startswith(prefix):
            continue
        key = (title, tuple(texts))
        if key in seen:
            continue
        seen.add(key)
        found.append((title, texts))
    return found


def _menus():
    """Every ``QMenu`` Qt has now, or ``None`` when Qt is not there."""
    qt = _import_qt()
    if qt is None:
        return None
    _, _, QtWidgets, _, _ = qt
    try:
        app = QtWidgets.QApplication.instance()
    except Exception:
        return None
    if app is None:
        return None
    menus = []
    for source in ("allWidgets", "topLevelWidgets"):
        try:
            widgets = list(getattr(app, source)())
        except Exception:
            continue
        for widget in widgets:
            try:
                if isinstance(widget, QtWidgets.QMenu):
                    menus.append(widget)
            except Exception:
                continue
    return menus


def find_toolbar(widget, toolbar_name):
    qt = _import_qt()
    if qt is None or widget is None:
        return None
    _, _, QtWidgets, _, _ = qt

    for cwidget in widget.children():
        if type(cwidget) == QtWidgets.QToolBar and cwidget.objectName() == toolbar_name:
            return cwidget
    return None


def set_toobar_visible(w, toolbar_name):
    qt = _import_qt()
    if qt is None or w is None:
        return False
    _, QtCore, QtWidgets, QtGui, _ = qt

    widget = get_qmain_window(w)
    if widget is None:
        return False

    tb_widget = find_toolbar(widget, toolbar_name)
    if tb_widget is None:
        return False
    if not tb_widget.isVisible():
        tb_widget.setEnabled(True)
        tb_widget.setVisible(True)
        return True
    try:
        # Qt 6 moved the toolbar areas into QtCore.Qt.ToolBarArea
        area = getattr(getattr(QtCore.Qt, "ToolBarArea", QtCore.Qt), "TopToolBarArea", 4)
        widget.addToolBar(area, tb_widget)
    except Exception:
        pass
    return False


class enable_toolbar_t(ida_kernwin.UI_Hooks):
    def __init__(self, toolbar_name):
        self.toolbar_name = toolbar_name
        ida_kernwin.UI_Hooks.__init__(self)
        self.hook()

    def ready_to_run(self):
        self.enable_toolbar()

    def enable_toolbar(self):
        try:
            widget = ida_kernwin.open_navband_window(ida_kernwin.get_screen_ea(), 1)
        except Exception:
            widget = None
        if widget is not None:
            set_toobar_visible(widget, self.toolbar_name)

    def __del__(self):
        try:
            self.unhook()
        except Exception:
            pass


class dark_mode_checker_t(object):

    @staticmethod
    def is_dark_mode():
        return dark_mode_checker_t.is_dark_mode_with_main()

    @staticmethod
    def get_main_window():
        qt = _import_qt()
        if qt is None:
            return None
        _, _, QtWidgets, _, _ = qt

        candidates = list(QtWidgets.QApplication.topLevelWidgets())
        for widget in [QtWidgets.QApplication.activeWindow(),
                       QtWidgets.QApplication.focusWidget()] + candidates:
            while widget:
                if isinstance(widget, QtWidgets.QMainWindow):
                    return widget
                widget = widget.parent()
        return None

    @staticmethod
    def _is_dark_mode(bgcolor, threshold=128):
        """True when every channel of ``bgcolor`` (a Qt QRgb) is dark.

        ``QRgb`` is ``0xAARRGGBB``: the red channel is the high byte, the blue
        one the low byte.  The alpha byte is dropped, so a fully transparent
        black (``0xff000000``) counts as black, which is what a widget that was
        not painted yet looks like.
        """
        if bgcolor >= 0:
            bgcolor &= 0xffffff
            red = bgcolor >> 16
            green = (bgcolor >> 8) & 0xff
            blue = bgcolor & 0xff
            if red < threshold and green < threshold and blue < threshold:
                return True
        return False

    @staticmethod
    def is_dark_mode_with_main():
        qt = _import_qt()
        if qt is None:
            return False
        _, _, QtWidgets, _, _ = qt

        widget = dark_mode_checker_t.get_main_window()
        if not isinstance(widget, QtWidgets.QMainWindow):
            return False
        bgcolor = dark_mode_checker_t.get_bgcolor(x=0, y=0, w=widget)
        if bgcolor < 0:
            return False
        return dark_mode_checker_t._is_dark_mode(bgcolor)

    @staticmethod
    def get_bgcolor(x=0, y=0, w=None):
        bgcolor = -1
        qt = _import_qt()
        if qt is None or w is None:
            return bgcolor
        _, QtCore, QtWidgets, QtGui, wrapinstance = qt

        try:
            if str(w).startswith("<Swig Object of type 'TWidget *' at") and str(type(w)) in [
                    "<class 'SwigPyObject'>", "<type 'SwigPyObject'>"]:
                widget = wrapinstance(int(w), QtWidgets.QWidget)
            else:
                widget = w

            # one pixel: the width/height are not positions
            pixmap = widget.grab(QtCore.QRect(x, y, 1, 1))
            image = QtGui.QImage(pixmap.toImage())
            bgcolor = image.pixel(0, 0)
        except Exception:
            bgcolor = -1
        return bgcolor
