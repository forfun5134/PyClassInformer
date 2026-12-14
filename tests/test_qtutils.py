"""Tests of the Qt helpers: the binding choice and the promise to degrade.

IDA 9.5 runs PySide6, older versions run PyQt5, and idalib/text mode runs
neither.  Every helper here promises to return a neutral value instead of
raising in that last case -- the plugin is used from idalib too -- and the
binding is chosen by the IDA version.  Neither promise needs a real Qt to be
checked: the binding modules are faked, and "no Qt at all" is the sandbox.
"""

import os
import sys
import types
import unittest

#: `python3 -m unittest test_qtutils` from `tests/` puts neither the mock nor the
#: package on the path; the runner adds both, this keeps the file runnable alone
HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(HERE, "mock_ida"), os.path.dirname(HERE)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def _fake_qt(version="6.12.0"):
    """A stand-in module for PySide6/PyQt5, with the names the helpers use."""
    return types.SimpleNamespace(
        QtCore=types.SimpleNamespace(qVersion=lambda: version, Qt=types.SimpleNamespace()),
        QtWidgets=types.SimpleNamespace(QWidget=object, QSplitter=object,
                                        QToolBar=object, QMainWindow=object),
        QtGui=types.SimpleNamespace(QImage=object),
    )


_QT_MODULES = ("PySide6", "shiboken6", "PyQt5", "sip")


class QtTestCase(unittest.TestCase):
    """A test that controls which binding is importable and which IDA is running."""

    def setUp(self):
        self.saved_modules = dict((name, sys.modules.get(name)) for name in _QT_MODULES)
        import ida_idaapi
        import ida_pro
        self.saved_sdk = ida_pro.IDA_SDK_VERSION
        #: ``ida_idaapi`` never has the macro in a real IDA (it is exported by
        #: ``ida_pro``, pro.h:36), so a test that writes one there has to take it
        #: away again: the value is kept with whether it was there at all, or the
        #: next test module finds an attribute the export list does not have
        #: (round 141 -- two tests here used to leave ``0`` and ``940`` behind)
        self.saved_api = (hasattr(ida_idaapi, "IDA_SDK_VERSION"),
                          getattr(ida_idaapi, "IDA_SDK_VERSION", None))

    def tearDown(self):
        for name, module in self.saved_modules.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
        import ida_idaapi
        import ida_pro
        ida_pro.IDA_SDK_VERSION = self.saved_sdk
        was_there, value = self.saved_api
        if was_there:
            ida_idaapi.IDA_SDK_VERSION = value
        elif hasattr(ida_idaapi, "IDA_SDK_VERSION"):
            del ida_idaapi.IDA_SDK_VERSION

    def use_sdk(self, version):
        import ida_pro
        ida_pro.IDA_SDK_VERSION = version

    def use_api_sdk_version(self, value):
        """Write ``ida_idaapi.IDA_SDK_VERSION`` -- an attribute a real IDA lacks.

        ``tearDown`` takes it away again (round 141), so a test can set the
        decoy the Qt code must not believe without having to restore it.
        """
        import ida_idaapi
        ida_idaapi.IDA_SDK_VERSION = value

    def install(self, pyside6=True, pyqt5=True, version="6.12.0"):
        """Make exactly the requested bindings importable.

        A ``None`` in ``sys.modules`` makes ``import`` raise ImportError, which is
        what a missing binding does.
        """
        for name in _QT_MODULES:
            sys.modules.pop(name, None)
        sys.modules["PySide6"] = _fake_qt(version) if pyside6 else None
        sys.modules["shiboken6"] = (types.SimpleNamespace(wrapInstance=lambda *a: a)
                                    if pyside6 else None)
        sys.modules["PyQt5"] = _fake_qt(version) if pyqt5 else None
        sys.modules["sip"] = (types.SimpleNamespace(wrapinstance=lambda *a: a)
                              if pyqt5 else None)


class TestTheBindingChoice(QtTestCase):
    """Which Qt binding is used, and in which order."""

    def test_ida_92_and_later_uses_pyside6(self):
        import pyclassinformer.qtutils as qtutils
        self.install()
        self.use_sdk(950)
        self.assertEqual(qtutils._import_qt()[0], "pyside6")

    def test_older_ida_uses_pyqt5(self):
        import pyclassinformer.qtutils as qtutils
        self.install()
        self.use_sdk(910)
        self.assertEqual(qtutils._import_qt()[0], "pyqt5")

    def test_the_other_binding_is_the_fallback(self):
        import pyclassinformer.qtutils as qtutils
        # the preferred one is missing, the other one is there
        self.install(pyside6=False)
        self.use_sdk(950)
        self.assertEqual(qtutils._import_qt()[0], "pyqt5")
        self.install(pyqt5=False)
        self.use_sdk(910)
        self.assertEqual(qtutils._import_qt()[0], "pyside6")

    def test_the_boundary_is_ida_92(self):
        import pyclassinformer.qtutils as qtutils
        self.install()
        for version, binding in ((919, "pyqt5"), (920, "pyside6")):
            self.use_sdk(version)
            self.assertEqual(qtutils._import_qt()[0], binding, version)

    def test_no_binding_at_all_is_not_an_error(self):
        import pyclassinformer.qtutils as qtutils
        self.install(pyside6=False, pyqt5=False)
        self.assertIsNone(qtutils._import_qt())
        self.assertFalse(qtutils.can_use_qt())
        self.assertEqual(qtutils.get_qver(), (0, 0))

    def test_the_version_is_two_numbers(self):
        import pyclassinformer.qtutils as qtutils
        for reported, expected in (("6.12.0", (6, 12)), ("6", (6, 0)),
                                   ("5.15.2", (5, 15))):
            self.install(version=reported)
            self.assertEqual(qtutils.get_qver(), expected, reported)

    def test_the_sdk_version_is_a_number_or_zero(self):
        import ida_idaapi
        import ida_pro
        import pyclassinformer.qtutils as qtutils
        self.assertEqual(qtutils.ida_sdk_version(), 950)
        for broken in ("not a version", None, object()):
            ida_pro.IDA_SDK_VERSION = broken
            ida_idaapi.IDA_SDK_VERSION = 0
            self.assertEqual(qtutils.ida_sdk_version(), 0)

    def test_the_fallback_when_ida_compat_is_unavailable(self):
        """An embedding without ida_compat still gets the local lookup."""
        import ida_idaapi
        import ida_pro
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.qtutils as qtutils
        ida_pro.IDA_SDK_VERSION = 0
        ida_idaapi.IDA_SDK_VERSION = 940
        saved = ida_compat.get_sdk_version

        def broken():
            raise ImportError("no ida_compat here")

        ida_compat.get_sdk_version = broken
        try:
            self.assertEqual(qtutils.ida_sdk_version(), 940)
        finally:
            ida_compat.get_sdk_version = saved

    def test_the_last_resort_asks_ida_pro_first(self):
        """``pro.h:36`` exports the macro; ``ida_idaapi`` never has it.

        Reading only ``ida_idaapi`` (as the last resort used to) answers 0 in
        every real IDA, so the Qt binding was never chosen by version.
        """
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.qtutils as qtutils
        self.use_sdk(950)
        self.use_api_sdk_version(0)
        saved = ida_compat.get_sdk_version
        ida_compat.get_sdk_version = lambda: (_ for _ in ()).throw(ImportError("no"))
        try:
            self.assertEqual(qtutils.ida_sdk_version(), 950)
        finally:
            ida_compat.get_sdk_version = saved

    def test_the_last_resort_answers_zero_when_nothing_is_a_number(self):
        """A broken embedding must give 0, not raise."""
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.qtutils as qtutils
        import ida_pro
        ida_pro.IDA_SDK_VERSION = "not a version"
        self.use_api_sdk_version(object())
        saved = ida_compat.get_sdk_version
        ida_compat.get_sdk_version = lambda: (_ for _ in ()).throw(ImportError("no"))
        try:
            self.assertEqual(qtutils.ida_sdk_version(), 0)
        finally:
            ida_compat.get_sdk_version = saved


class TestTheDecoyIsTakenAway(QtTestCase):
    """What a Qt test writes into ``ida_idaapi`` does not outlive it.

    A real ``ida_idaapi`` has no ``IDA_SDK_VERSION`` (pro.h:36 exports the macro
    from ``ida_pro``), so an attribute a test writes there is a decoy -- and a
    decoy that stays behind is what made ``test_ida_version`` pass or fail
    depending on which module ran before it (round 141).
    """

    def test_the_decoy_is_there_inside_a_test(self):
        import ida_idaapi
        self.use_api_sdk_version(0)
        self.assertTrue(hasattr(ida_idaapi, "IDA_SDK_VERSION"))

    def test_a_reset_takes_the_decoy_away(self):
        """``harness.reset_modules()`` models what a real IDA has: no decoy.

        The teardown above is the fix for the two tests that wrote one; this is
        the net under a test that forgets (round 141).
        """
        import harness
        import ida_idaapi
        self.use_api_sdk_version(0)
        harness.reset_modules()
        self.assertFalse(hasattr(ida_idaapi, "IDA_SDK_VERSION"))

    def test_tear_down_takes_the_decoy_away(self):
        import ida_idaapi

        class Case(QtTestCase):
            def runTest(self):
                self.use_api_sdk_version(0)

        case = Case()
        case.setUp()
        try:
            case.runTest()
            self.assertTrue(hasattr(ida_idaapi, "IDA_SDK_VERSION"))
        finally:
            case.tearDown()
        self.assertFalse(hasattr(ida_idaapi, "IDA_SDK_VERSION"))


class TestWithoutQt(QtTestCase):
    """The documented promise: a neutral value, never an exception."""

    def setUp(self):
        QtTestCase.setUp(self)
        self.install(pyside6=False, pyqt5=False)
        import pyclassinformer.qtutils as qtutils
        self.qtutils = qtutils

    def test_the_helpers_return_their_neutral_value(self):
        qtutils = self.qtutils
        self.assertFalse(qtutils.can_use_qt())
        self.assertEqual(qtutils.get_qver(), (0, 0))
        self.assertIsNone(qtutils.get_widget(0x1234))
        self.assertIsNone(qtutils.get_qmain_window(0x1234))
        self.assertIsNone(qtutils.find_toolbar(object(), "Standard"))
        self.assertFalse(qtutils.set_toobar_visible(0x1234, "Standard"))
        self.assertEqual(qtutils.dark_mode_checker_t.get_bgcolor(), -1)
        self.assertEqual(qtutils.dark_mode_checker_t.get_bgcolor(w=object()), -1)
        self.assertIsNone(qtutils.dark_mode_checker_t.get_main_window())
        self.assertFalse(qtutils.dark_mode_checker_t.is_dark_mode())
        self.assertFalse(qtutils.dark_mode_checker_t.is_dark_mode_with_main())

    def test_none_is_not_a_widget(self):
        """``None`` is what IDA hands over when there is no widget."""
        qtutils = self.qtutils
        self.assertIsNone(qtutils.get_widget(None))
        self.assertIsNone(qtutils.get_qmain_window(None))
        self.assertIsNone(qtutils.find_toolbar(None, "Standard"))
        self.assertFalse(qtutils.set_toobar_visible(None, "Standard"))


class TestDarkMode(QtTestCase):
    """The colours a widget background can have, as ``QRgb`` values."""

    def setUp(self):
        QtTestCase.setUp(self)
        self.install(pyside6=False, pyqt5=False)
        import pyclassinformer.qtutils as qtutils
        self.checker = qtutils.dark_mode_checker_t

    def test_the_channels_are_read_in_the_qt_order(self):
        # QRgb is 0xAARRGGBB: red high, blue low
        self.assertTrue(self.checker._is_dark_mode(0x000000))
        self.assertFalse(self.checker._is_dark_mode(0xffffff))
        # one bright channel is enough to make it a light background
        self.assertFalse(self.checker._is_dark_mode(0xff0000))
        self.assertFalse(self.checker._is_dark_mode(0x00ff00))
        self.assertFalse(self.checker._is_dark_mode(0x0000ff))
        self.assertTrue(self.checker._is_dark_mode(0x7f0000))
        self.assertTrue(self.checker._is_dark_mode(0x007f00))
        self.assertTrue(self.checker._is_dark_mode(0x00007f))

    def test_the_threshold_is_the_boundary(self):
        self.assertTrue(self.checker._is_dark_mode(0x7f7f7f))
        self.assertFalse(self.checker._is_dark_mode(0x808080))
        self.assertFalse(self.checker._is_dark_mode(0x008000))
        self.assertTrue(self.checker._is_dark_mode(0x008000, threshold=129))

    def test_alpha_is_ignored(self):
        # a widget that was never painted reports a transparent black
        self.assertTrue(self.checker._is_dark_mode(0xff000000))
        self.assertFalse(self.checker._is_dark_mode(0xffffffff))

    def test_the_channel_names_are_the_qt_ones(self):
        """``QRgb`` is ``0xAARRGGBB``: a swapped name is a trap for the next edit.

        The comparison of the three channels is symmetric, so no *behaviour*
        test can tell a mislabelled channel from a correct one; this reads the
        code, which is where the mistake lives.
        """
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "pyclassinformer", "qtutils.py"), encoding="utf-8") as f:
            source = f.read()
        self.assertIn("red = bgcolor >> 16", source)
        self.assertIn("green = (bgcolor >> 8) & 0xff", source)
        self.assertIn("blue = bgcolor & 0xff", source)

    def test_a_missing_colour_is_not_dark(self):
        self.assertFalse(self.checker._is_dark_mode(-1))
        self.assertFalse(self.checker._is_dark_mode(-0x1000))


class TestTheToolbarHook(QtTestCase):
    """The hook that re-shows IDA's own toolbar."""

    def setUp(self):
        QtTestCase.setUp(self)
        self.install(pyside6=False, pyqt5=False)
        import pyclassinformer.qtutils as qtutils
        self.qtutils = qtutils
        self.hooks = []

    def tearDown(self):
        for hook in self.hooks:
            hook.__del__()
        QtTestCase.tearDown(self)

    def make_hook(self):
        hook = self.qtutils.enable_toolbar_t("Standard")
        self.hooks.append(hook)
        return hook

    def test_the_hook_is_installed_and_removed(self):
        hook = self.make_hook()
        self.assertTrue(hook.hooked)
        hook.__del__()
        self.assertFalse(hook.hooked)

    def test_a_navband_window_that_is_not_there_is_fine(self):
        """IDA returns None until the window is open: nothing is shown."""
        qtutils = self.qtutils
        calls = []
        saved = qtutils.set_toobar_visible
        qtutils.set_toobar_visible = lambda w, name: calls.append((w, name))
        try:
            hook = self.make_hook()
            hook.ready_to_run()          # open_navband_window() -> None
            hook.enable_toolbar()
        finally:
            qtutils.set_toobar_visible = saved
        self.assertEqual(calls, [])

    def test_a_navband_window_is_shown(self):
        """The hook gets the window IDA opened and re-shows the toolbar in it."""
        import ida_kernwin
        qtutils = self.qtutils
        window = object()
        calls = []
        saved_open = ida_kernwin.open_navband_window
        saved_show = qtutils.set_toobar_visible
        ida_kernwin.open_navband_window = lambda ea, zoom: window
        qtutils.set_toobar_visible = lambda w, name: calls.append((w, name))
        try:
            hook = self.make_hook()
            hook.ready_to_run()
        finally:
            ida_kernwin.open_navband_window = saved_open
            qtutils.set_toobar_visible = saved_show
        self.assertEqual(calls, [(window, "Standard")])

    def test_a_failing_unhook_is_swallowed(self):
        """``__del__`` runs while IDA shuts down: an exception there is noise.

        Round 190 gave this test an assertion: it used to hold only that nothing
        was raised, which a destructor that did nothing at all would also pass.
        The destructor has to *try* the unhook, and a hook that could not be
        removed is still installed -- it may not be claimed as gone.
        """
        hook = self.make_hook()
        calls = []

        def raising_unhook():
            calls.append(True)
            raise ValueError("boom")

        hook.unhook = raising_unhook
        hook.__del__()               # must not raise
        self.assertEqual([True], calls, "the destructor should try to unhook")
        self.assertTrue(hook.hooked,
                        "an unhook that raised must not be claimed as done")

    def test_a_failing_navband_window_is_swallowed(self):
        """A hook that raises would break IDA's own event loop."""
        import ida_kernwin
        saved = ida_kernwin.open_navband_window
        ida_kernwin.open_navband_window = _raise
        try:
            hook = self.make_hook()
            hook.enable_toolbar()        # must not raise
            hook.ready_to_run()
        finally:
            ida_kernwin.open_navband_window = saved
        self.assertTrue(hook.hooked)


def _raise(*args, **kwargs):
    raise ValueError("boom")


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------------
# a fake Qt whose widgets are plain objects: the walking logic, not Qt itself
# --------------------------------------------------------------------------
class _Widget(object):
    def __init__(self, title="", parent=None):
        self._title = title
        self._parent = parent
        self._children = []

    def windowTitle(self):
        return self._title

    def parent(self):
        return self._parent

    def children(self):
        return list(self._children)

    def add(self, child):
        self._children.append(child)
        return child


class _Splitter(_Widget):
    pass


class _MainWindow(_Widget):
    def __init__(self, title="", parent=None):
        _Widget.__init__(self, title, parent)
        self.toolbars = []

    def addToolBar(self, area, toolbar):
        self.toolbars.append((area, toolbar))


class _ToolBar(_Widget):
    def __init__(self, name, parent=None):
        _Widget.__init__(self, "", parent)
        self._name = name
        self.visible = True
        self.enabled = True
        self.calls = []

    def objectName(self):
        return self._name

    def isVisible(self):
        return self.visible

    def setEnabled(self, value):
        self.enabled = value
        self.calls.append(("enabled", value))

    def setVisible(self, value):
        self.visible = value
        self.calls.append(("visible", value))


class _Pixmap(object):
    def __init__(self, colour):
        self.colour = colour

    def toImage(self):
        # the fake QImage reads the colour straight from what it was given
        return self


class _Image(object):
    def __init__(self, image):
        self._image = image

    def pixel(self, x, y):
        return self._image.colour


class _GrabbingWidget(object):
    """A widget that reports the colour it was painted with."""

    def __init__(self, colour=None, error=None):
        self.colour = colour
        self.error = error
        self.rects = []

    def grab(self, rect):
        self.rects.append(rect)
        if self.error is not None:
            raise self.error
        return _Pixmap(self.colour)


class _Unwanted(_Widget):
    """A widget of a type the helpers never look for."""


class _Application(object):
    active = None
    focus = None
    top = []

    @classmethod
    def activeWindow(cls):
        return cls.active

    @classmethod
    def focusWidget(cls):
        return cls.focus

    @classmethod
    def topLevelWidgets(cls):
        return list(cls.top)


class TestTheWidgetWalk(QtTestCase):
    """The parent chain walks: where they stop, and what they return."""

    def setUp(self):
        QtTestCase.setUp(self)
        self.main = _MainWindow("IDA")
        self.splitter = _Splitter("splitter", self.main)
        self.plain = _Widget("plain", self.splitter)
        # the widget IDA hands over is not one of the types looked for
        self.head = _Unwanted("head", self.plain)
        self.wrapped = []
        self.install(pyside6=False, pyqt5=False)
        self.install_widgets()

    def install_widgets(self, top_toolbar_area=None):
        """Install a fake binding whose widgets are the classes above."""
        qt_core = types.SimpleNamespace(
            qVersion=lambda: "6.12.0",
            Qt=types.SimpleNamespace(),
            QRect=lambda x, y, w, h: (x, y, w, h))
        if top_toolbar_area is not None:
            qt_core.Qt = types.SimpleNamespace(
                ToolBarArea=types.SimpleNamespace(TopToolBarArea=top_toolbar_area))
        QtWidgets = types.SimpleNamespace(
            QWidget=_Widget, QSplitter=_Splitter, QToolBar=_ToolBar,
            QMainWindow=_MainWindow, QApplication=_Application)
        fake = types.SimpleNamespace(QtCore=qt_core, QtWidgets=QtWidgets,
                                     QtGui=types.SimpleNamespace(QImage=_Image))

        def wrapinstance(value, cls=None):
            self.wrapped.append((value, cls))
            return self.head

        sys.modules["PySide6"] = fake
        sys.modules["shiboken6"] = types.SimpleNamespace(wrapInstance=wrapinstance)

    def test_the_first_wanted_widget_is_found(self):
        import pyclassinformer.qtutils as qtutils
        self.assertIs(qtutils.get_widget(0x1234), self.plain)

    def test_a_title_has_to_match(self):
        import pyclassinformer.qtutils as qtutils
        self.assertIsNone(qtutils.get_widget(0x1234, title="other"))
        self.assertIs(qtutils.get_widget(0x1234, title="splitter"), self.splitter)

    def test_the_walk_stops_at_the_main_window(self):
        import pyclassinformer.qtutils as qtutils
        above = _Widget("above", _Widget("higher"))
        self.main._parent = above
        self.assertIsNone(qtutils.get_widget(0x1234, widget_types=set()))
        self.assertIsNone(qtutils.get_widget(0x1234, title="above", max_try=1))
        # the walk is bounded: an endless parent chain must not hang IDA
        # the widget IDA hands over counts as the first step, so the splitter is
        # reached on the third one
        self.assertIsNone(qtutils.get_widget(0x1234, title="splitter", max_try=2))
        self.assertIs(qtutils.get_widget(0x1234, title="splitter", max_try=3),
                      self.splitter)
        # the main window itself is never returned, even when it is a wanted type
        self.assertIsNone(qtutils.get_widget(0x1234, title="IDA"))

    def test_the_main_window_is_found(self):
        import pyclassinformer.qtutils as qtutils
        self.assertIs(qtutils.get_qmain_window(0x1234), self.main)

    def test_the_main_window_walk_has_its_own_limit(self):
        """``get_qmain_window``'s default is the same 100, and it is a second copy.

        The two walks are separate functions with separate defaults, so a table
        row that names one site names the other too -- and moving only this one
        changed nothing any test could see, because every chain the tests build
        is two or three widgets deep.  A chain of fifty is under the limit and
        over a limit of one.
        """
        import pyclassinformer.qtutils as qtutils
        parent = self.main
        for step in range(50):
            parent = _Widget("level%d" % (step,), parent)
        self.head = parent
        self.assertIs(qtutils.get_qmain_window(0x1234), self.main)
        # a limit of one is what the moved default would be, and it is not enough
        self.assertIsNone(qtutils.get_qmain_window(0x1234, max_try=1))

    def test_no_widget_is_no_answer(self):
        import pyclassinformer.qtutils as qtutils
        self.head = None
        self.assertIsNone(qtutils.get_widget(0x1234))
        self.assertIsNone(qtutils.get_qmain_window(0x1234))

    def test_a_toolbar_is_found_by_its_object_name(self):
        import pyclassinformer.qtutils as qtutils
        wanted = self.main.add(_ToolBar("Standard"))
        self.main.add(_ToolBar("Other"))
        self.assertIs(qtutils.find_toolbar(self.main, "Standard"), wanted)
        self.assertIsNone(qtutils.find_toolbar(self.main, "Missing"))

    def test_a_hidden_toolbar_is_shown(self):
        import pyclassinformer.qtutils as qtutils
        toolbar = self.main.add(_ToolBar("Standard"))
        toolbar.visible = False
        self.assertTrue(qtutils.set_toobar_visible(0x1234, "Standard"))
        self.assertEqual(toolbar.calls, [("enabled", True), ("visible", True)])
        self.assertEqual(self.main.toolbars, [])

    def test_a_visible_toolbar_is_moved_to_the_top(self):
        import pyclassinformer.qtutils as qtutils
        toolbar = self.main.add(_ToolBar("Standard"))
        self.assertFalse(qtutils.set_toobar_visible(0x1234, "Standard"))
        self.assertEqual(self.main.toolbars, [(4, toolbar)])

    def test_the_toolbar_area_comes_from_qt6(self):
        import pyclassinformer.qtutils as qtutils
        self.install_widgets(top_toolbar_area=1)
        toolbar = self.main.add(_ToolBar("Standard"))
        self.assertFalse(qtutils.set_toobar_visible(0x1234, "Standard"))
        self.assertEqual(self.main.toolbars, [(1, toolbar)])

    def test_a_toolbar_that_cannot_be_moved_is_not_an_error(self):
        """``addToolBar`` can refuse; the toolbar is where it was."""
        import pyclassinformer.qtutils as qtutils

        class _Refusing(_MainWindow):
            def addToolBar(self, area, toolbar):
                raise RuntimeError("boom")

        main = _Refusing("IDA")
        toolbar = main.add(_ToolBar("Standard"))
        saved = qtutils.get_qmain_window
        qtutils.get_qmain_window = lambda w: main
        try:
            self.assertFalse(qtutils.set_toobar_visible(0x1234, "Standard"))
        finally:
            qtutils.get_qmain_window = saved
        self.assertIsNotNone(toolbar)

    def test_an_empty_toolbar_is_reported(self):
        import pyclassinformer.qtutils as qtutils
        self.assertFalse(qtutils.set_toobar_visible(0x1234, "Standard"))

        self.main._parent = None
        self.head = _Widget("not a main window")
        self.assertFalse(qtutils.set_toobar_visible(0x1234, "Standard"))
        self.assertEqual(self.wrapped[-1], (0x1234, _Widget))


class TestTheBackgroundColour(QtTestCase):
    """One pixel of the main window, wrapped or not."""

    def setUp(self):
        QtTestCase.setUp(self)
        self.wrapped = []
        self.head = None
        TestTheWidgetWalk.install_widgets(self)

    def test_one_pixel_is_grabbed(self):
        """The rectangle is a position and a *size*: 1x1, wherever the pixel is."""
        import pyclassinformer.qtutils as qtutils
        widget = _GrabbingWidget(0x00203040)
        self.assertEqual(qtutils.dark_mode_checker_t.get_bgcolor(w=widget), 0x00203040)
        self.assertEqual(widget.rects, [(0, 0, 1, 1)])
        self.assertEqual(
            qtutils.dark_mode_checker_t.get_bgcolor(x=5, y=7, w=widget), 0x00203040)
        self.assertEqual(widget.rects, [(0, 0, 1, 1), (5, 7, 1, 1)])

    def test_a_widget_that_cannot_be_grabbed(self):
        import pyclassinformer.qtutils as qtutils
        widget = _GrabbingWidget(error=RuntimeError("boom"))
        self.assertEqual(qtutils.dark_mode_checker_t.get_bgcolor(w=widget), -1)

    def test_a_swig_object_is_wrapped(self):
        """IDA hands over a ``TWidget *`` Swig object: wrap it, do not grab it."""
        import pyclassinformer.qtutils as qtutils

        class _Meta(type):
            def __str__(cls):
                return "<class 'SwigPyObject'>"

        class _Swig(object, metaclass=_Meta):
            def __str__(self):
                return "<Swig Object of type 'TWidget *' at 0x1234>"

            def __int__(self):
                return 0x1234

        widget = _GrabbingWidget(0x00101010)
        self.head = widget
        self.assertEqual(qtutils.dark_mode_checker_t.get_bgcolor(w=_Swig()), 0x00101010)
        self.assertEqual(self.wrapped, [(0x1234, _Widget)])

    def test_a_plain_widget_is_used_as_it_is(self):
        import pyclassinformer.qtutils as qtutils
        widget = _GrabbingWidget(0x00101010)
        self.assertEqual(qtutils.dark_mode_checker_t.get_bgcolor(w=widget), 0x00101010)
        self.assertEqual(self.wrapped, [])


class TestTheMainWindow(QtTestCase):
    """Finding IDA's main window and asking whether it is dark."""

    def setUp(self):
        QtTestCase.setUp(self)
        self.wrapped = []
        self.head = None
        TestTheWidgetWalk.install_widgets(self)

    def test_the_active_window_chain_wins(self):
        import pyclassinformer.qtutils as qtutils
        main = _MainWindow("IDA")
        _Application.active = _Widget("child", main)
        _Application.focus = None
        _Application.top = []
        try:
            self.assertIs(qtutils.dark_mode_checker_t.get_main_window(), main)
        finally:
            _Application.active = None

    def test_the_top_level_widgets_are_the_last_resort(self):
        import pyclassinformer.qtutils as qtutils
        main = _MainWindow("IDA")
        _Application.active = None
        _Application.focus = _Widget("child", _Splitter("x", main))
        _Application.top = [_Widget("free")]
        try:
            self.assertIs(qtutils.dark_mode_checker_t.get_main_window(), main)
        finally:
            _Application.focus = None
            _Application.top = []

    def test_no_main_window(self):
        import pyclassinformer.qtutils as qtutils
        _Application.active = _Widget("free")
        _Application.focus = None
        _Application.top = []
        try:
            self.assertIsNone(qtutils.dark_mode_checker_t.get_main_window())
            self.assertFalse(qtutils.dark_mode_checker_t.is_dark_mode_with_main())
        finally:
            _Application.active = None

    def test_a_dark_and_a_light_main_window(self):
        import pyclassinformer.qtutils as qtutils
        checker = qtutils.dark_mode_checker_t
        saved_main, saved_bg = checker.get_main_window, checker.get_bgcolor
        main = _MainWindow("IDA")
        try:
            checker.get_main_window = staticmethod(lambda: main)
            checker.get_bgcolor = staticmethod(lambda x=0, y=0, w=None: 0x00141414)
            self.assertTrue(checker.is_dark_mode_with_main())
            self.assertTrue(checker.is_dark_mode())
            checker.get_bgcolor = staticmethod(lambda x=0, y=0, w=None: 0x00f0f0f0)
            self.assertFalse(checker.is_dark_mode_with_main())
            checker.get_bgcolor = staticmethod(lambda x=0, y=0, w=None: -1)
            self.assertFalse(checker.is_dark_mode_with_main())
            checker.get_main_window = staticmethod(lambda: None)
            self.assertFalse(checker.is_dark_mode_with_main())
        finally:
            checker.get_main_window, checker.get_bgcolor = saved_main, saved_bg


class _MenuItem(object):
    """A stand-in ``QAction``: the text is all this walk reads."""

    def __init__(self, text):
        self._text = text

    def text(self):
        return self._text


class _Menu(object):
    """A stand-in ``QMenu``: a title and the texts of its actions."""

    def __init__(self, title, texts, error=None, title_error=None):
        self._title = title
        self._texts = texts
        self._error = error
        self._title_error = title_error

    def title(self):
        if self._title_error is not None:
            raise self._title_error
        return self._title

    def actions(self):
        if self._error is not None:
            raise self._error
        return [_MenuItem(text) for text in self._texts]


class _MenuApplication(object):
    """A stand-in ``QApplication`` for the menu walk.

    ``instance_error`` and ``all_error`` are how a *wrapper* fails: a PySide
    object whose method raises is not the same as a Qt that is not there
    (round 170 enters the two handlers of ``qtutils._menus()`` that say so).
    """

    menus = []
    has_instance = True
    instance_error = None
    all_error = None

    @classmethod
    def instance(cls):
        if cls.instance_error is not None:
            raise cls.instance_error
        return cls if cls.has_instance else None

    @classmethod
    def allWidgets(cls):
        if cls.all_error is not None:
            raise cls.all_error
        return list(cls.menus)

    @classmethod
    def topLevelWidgets(cls):
        return list(cls.menus)


class _LyingWidget(object):
    """A wrapper whose ``__class__`` raises: ``isinstance()`` cannot answer."""

    @property
    def __class__(self):
        raise RuntimeError("this wrapper does not say what it is")


class TestTheMenuWalk(QtTestCase):
    """The question the action API cannot answer: what a menu actually holds.

    ``get_action_label()`` says only that an action *name* is taken
    (kernwin.hpp:6235-6240) and ``attach_action_to_menu()`` only "success"
    (:5752) -- a real IDA answered ``True`` to all fourteen calls of round 115
    and still drew three of the seven entries (round 116).
    """

    def install_menus(self, menus, instance=True):
        qt_core = types.SimpleNamespace(qVersion=lambda: "6.12.0",
                                        Qt=types.SimpleNamespace())
        QtWidgets = types.SimpleNamespace(
            QMenu=_Menu, QApplication=_MenuApplication, QWidget=object,
            QSplitter=object, QToolBar=object, QMainWindow=object)
        fake = types.SimpleNamespace(QtCore=qt_core, QtWidgets=QtWidgets,
                                     QtGui=types.SimpleNamespace(QImage=object))
        sys.modules["PySide6"] = fake
        sys.modules["shiboken6"] = types.SimpleNamespace(wrapInstance=lambda *a: a)
        sys.modules["PyQt5"] = None
        sys.modules["sip"] = None
        self.use_sdk(950)
        _MenuApplication.menus = list(menus)
        _MenuApplication.has_instance = instance
        _MenuApplication.instance_error = None
        _MenuApplication.all_error = None

    def test_the_menus_that_hold_our_items_are_found(self):
        import pyclassinformer.qtutils as qtutils
        self.install_menus([
            _Menu("File", ["Open", "Save"]),
            _Menu("Plugins", ["PyClassInformer", "PyClassInformer: Export RTTI report as JSON..."]),
        ])
        found = qtutils.menus_holding("PyClassInformer")
        self.assertEqual(found, [("Plugins", ["PyClassInformer",
                                              "PyClassInformer: Export RTTI report as JSON..."])])

    def test_our_own_menu_is_returned_even_when_it_is_empty(self):
        """"The menu is there and empty" and "there is no menu" are different."""
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_Menu("PyClassInformer", []),
                            _Menu("File", ["Open"])])
        self.assertEqual(qtutils.menus_holding("PyClassInformer"),
                         [("PyClassInformer", [])])

    def test_a_menu_with_none_of_our_items_is_not_returned(self):
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_Menu("File", ["Open", "NotPyClassInformer"]),
                            _Menu("Options", [""])])
        self.assertEqual(qtutils.menus_holding("PyClassInformer"), [])

    def test_a_menu_that_cannot_be_read_is_skipped(self):
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_Menu("broken", [], error=RuntimeError("no actions")),
                            _Menu("Plugins", ["PyClassInformer: ..."])])
        self.assertEqual(qtutils.menus_holding("PyClassInformer"),
                         [("Plugins", ["PyClassInformer: ..."])])

    def test_a_menu_whose_title_cannot_be_read_is_still_found_by_its_items(self):
        """The items are what was asked for; the title only labels the answer.

        A wrapper that raises on ``title()`` and answers ``actions()`` still
        holds this plugin's entries, so it is returned -- with an empty title,
        which is what the caller prints (round 158: this handler never ran).
        """
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_Menu("Plugins", ["PyClassInformer: Export RTTI report as text..."],
                                  title_error=RuntimeError("no title"))])
        self.assertEqual(qtutils.menus_holding("PyClassInformer"),
                         [("", ["PyClassInformer: Export RTTI report as text..."])])

    def test_two_wrappers_of_one_menu_are_one_answer(self):
        import pyclassinformer.qtutils as qtutils
        texts = ["PyClassInformer: Export RTTI report as text..."]
        self.install_menus([_Menu("Plugins", texts), _Menu("Plugins", texts)])
        self.assertEqual(qtutils.menus_holding("PyClassInformer"), [("Plugins", texts)])

    def test_no_qt_is_no_answer(self):
        import pyclassinformer.qtutils as qtutils
        self.install(pyside6=False, pyqt5=False)
        self.assertIsNone(qtutils.menus_holding("PyClassInformer"))

    def test_an_application_that_cannot_be_asked_is_no_answer(self):
        """``QApplication.instance()`` raising is a wrapper, not "there is no app"."""
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_Menu("Plugins", ["PyClassInformer: ..."])])
        _MenuApplication.instance_error = RuntimeError("no instance for you")
        self.assertIsNone(qtutils.menus_holding("PyClassInformer"))

    def test_a_list_of_widgets_that_cannot_be_read_is_skipped(self):
        """One source raising must not lose the menus the other source has."""
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_Menu("Plugins", ["PyClassInformer: ..."])])
        _MenuApplication.all_error = RuntimeError("not iterable today")
        self.assertEqual(qtutils.menus_holding("PyClassInformer"),
                         [("Plugins", ["PyClassInformer: ..."])])

    def test_a_widget_that_is_not_a_menu_is_skipped(self):
        """``allWidgets()`` is every widget Qt has, and most of them are not menus.

        The tests around this one hand the walk menus and a wrapper whose
        ``isinstance()`` *raises*; a live IDA answers a list that also holds
        toolbars, dock windows and the label of a tab.  Round 265 measured the
        half-taken branches of §10 and found this one: the walk had never been
        given an object that simply is not a ``QMenu``, so a walk that collected
        every widget it was given would have passed every test.
        """
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_MenuItem("a widget that is not a menu"),
                            _Menu("Plugins", ["PyClassInformer: ..."])])
        self.assertEqual(qtutils.menus_holding("PyClassInformer"),
                         [("Plugins", ["PyClassInformer: ..."])])

    def test_a_widget_that_cannot_be_classed_is_skipped(self):
        """``isinstance()`` on a wrapper that raises: the other widgets still count."""
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_LyingWidget(),
                            _Menu("Plugins", ["PyClassInformer: ..."])])
        self.assertEqual(qtutils.menus_holding("PyClassInformer"),
                         [("Plugins", ["PyClassInformer: ..."])])

    def test_no_application_is_no_answer(self):
        import pyclassinformer.qtutils as qtutils
        self.install_menus([_Menu("Plugins", ["PyClassInformer: ..."])], instance=False)
        self.assertIsNone(qtutils.menus_holding("PyClassInformer"))
