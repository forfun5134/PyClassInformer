"""Tests of the colors the result list and the Method Classifier reuse.

PyClassInformer paints the rows of a library class with the color IDA itself
uses for library functions, so it has to read that color back from the Functions
chooser.  The reading is the fragile part (which column holds the address?), the
fallbacks are the safe part (a default color, and a different default on a dark
theme).  Both are tested here.
"""

import unittest

import harness


class TestFuncColor(unittest.TestCase):

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.get_func_colors as colors
        self.colors = colors

    def _row(self, texts, color):
        import ida_kernwin
        return ida_kernwin.chooser_row_info_t(texts, color)

    def test_the_address_can_be_in_any_column(self):
        """The Functions chooser was rearranged between IDA versions and the
        user can rearrange it: every cell is tried."""
        cells = ["sub_401000", "00401000", ".text", "12"]
        for index in range(len(cells)):
            texts = list(cells)
            texts.insert(index, texts.pop(1))          # the address moves to `index`
            colors = self.colors.get_func_color([self._row(texts, 0x123456)],
                                                0x401000)
            self.assertEqual(colors, 0x123456, index)

    def test_another_function_is_not_matched(self):
        rows = [self._row(["sub_401000", "00401000", ".text", "12"], 0x123456)]
        self.assertEqual(self.colors.get_func_color(rows, 0x402000), -1)

    def test_no_function_is_minus_one(self):
        rows = [self._row(["sub_401000", "00401000"], 0x123456)]
        self.assertEqual(self.colors.get_func_color(rows, None), -1)

    def test_a_row_without_attrs_does_not_raise(self):
        import types
        row = types.SimpleNamespace(texts=["00401000"])
        self.assertEqual(self.colors.get_func_color([row], 0x401000), -1)

    def test_a_cell_that_is_not_an_address_is_skipped(self):
        rows = [self._row(["not an address", "sub_401000", "0x00401000"], 0x99)]
        self.assertEqual(self.colors.get_func_color(rows, 0x401000), 0x99)


class TestDefaultColors(unittest.TestCase):
    """The built-in colors are one rule, dark theme included."""

    def test_the_defaults(self):
        import pyclassinformer.get_func_colors as get_func_colors
        self.assertEqual(get_func_colors.default_colors(),
                         (get_func_colors.DEFAULT_GEN_COLOR,
                          get_func_colors.DEFAULT_LIB_COLOR))

    def test_a_dark_theme_changes_only_the_library_color(self):
        import pyclassinformer.get_func_colors as get_func_colors
        import pyclassinformer.qtutils as qtutils
        original = qtutils.dark_mode_checker_t.is_dark_mode
        qtutils.dark_mode_checker_t.is_dark_mode = staticmethod(lambda: True)
        try:
            gen, lib = get_func_colors.default_colors()
        finally:
            qtutils.dark_mode_checker_t.is_dark_mode = original
        self.assertEqual(gen, get_func_colors.DEFAULT_GEN_COLOR)
        self.assertEqual(lib, get_func_colors.DEFAULT_LIB_COLOR_DARK)

    def test_a_failing_theme_check_keeps_the_light_color(self):
        import pyclassinformer.get_func_colors as get_func_colors
        import pyclassinformer.qtutils as qtutils
        original = qtutils.dark_mode_checker_t.is_dark_mode

        def fails():
            raise RuntimeError("no Qt")

        qtutils.dark_mode_checker_t.is_dark_mode = staticmethod(fails)
        try:
            _, lib = get_func_colors.default_colors()
        finally:
            qtutils.dark_mode_checker_t.is_dark_mode = original
        self.assertEqual(lib, get_func_colors.DEFAULT_LIB_COLOR)


class TestTheDefaultColoursWrittenTwice(unittest.TestCase):
    """Round 190: the light-theme colours are named once and spelled five times.

    `get_func_colors.py:11-12` names `DEFAULT_GEN_COLOR` and `DEFAULT_LIB_COLOR`,
    and the signatures of the two result lists and of the Method Classifier write
    the same two numbers again (`mc_tree.py:224`, `:559`,
    `method_classifier.py:361`, `pci_chooser.py:253`, `:429`).  The values agree
    today; nothing held them together, and the copies are the *light* theme ones
    -- a caller in a dark session that says nothing gets them, which is why the
    plugin's own callers always pass what `default_colors()` answered
    (`pyclassinformer.py:135-142`).  This test is the holding-together: change one
    and the other has to change too.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.get_func_colors as colors
        self.colors = colors

    def signatures(self):
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.method_classifier as method_classifier
        import pyclassinformer.pci_chooser as pci_chooser
        return (
            mc_tree.mc_tree_t.__init__,
            mc_tree.show_mc_tree_t,
            method_classifier.method_classifier,
            pci_chooser.pci_chooser_t.__init__,
            pci_chooser.show_pci_chooser_t,
        )

    def test_the_five_signatures_default_to_the_named_colours(self):
        import inspect
        for function in self.signatures():
            parameters = inspect.signature(function).parameters
            self.assertIn("libcolor", parameters, function.__qualname__)
            self.assertIn("defcolor", parameters, function.__qualname__)
            self.assertEqual(self.colors.DEFAULT_LIB_COLOR,
                             parameters["libcolor"].default,
                             function.__qualname__)
            self.assertEqual(self.colors.DEFAULT_GEN_COLOR,
                             parameters["defcolor"].default,
                             function.__qualname__)

    def test_the_dark_colour_is_not_a_default_anywhere(self):
        """It is chosen per session by ``default_colors()``, not in a signature."""
        import inspect
        for function in self.signatures():
            parameters = inspect.signature(function).parameters
            for name in ("libcolor", "defcolor"):
                self.assertNotEqual(self.colors.DEFAULT_LIB_COLOR_DARK,
                                    parameters[name].default, function.__qualname__)


class TestGenLibColors(unittest.TestCase):
    """``get_gen_lib_func_colors()``: the chooser first, the defaults second."""

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.get_func_colors as colors
        import ida_funcs
        import image
        self.colors = colors
        self.funcs = ida_funcs
        # one library function and one user function
        self.lib = ida_funcs.func_t(0x1000, 0x1020, ida_funcs.FUNC_LIB)
        self.user = ida_funcs.func_t(0x2000, 0x2040, 0)
        image.IMAGE.funcs[0x1000] = self.lib
        image.IMAGE.funcs[0x2000] = self.user

    def _chooser_rows(self, lib_color, user_color):
        import ida_kernwin
        ida_kernwin.CHOOSER_ROWS["Functions"] = [
            (["WinMain", "00001000", ".text", "32"], lib_color),
            (["main", "00002000", ".text", "64"], user_color),
        ]

    def test_a_chooser_that_raises_falls_back_to_the_defaults(self):
        """``get_chooser_data()`` raises: the two colours IDA uses are defaults.

        ``AttributeError`` is the documented answer for an IDA without
        ``get_chooser_rows()`` (8.3 and older); anything else is a database that
        cannot be asked.  Both leave the plugin with the built-in colours instead
        of a traceback from the run (round 158: neither handler ever ran).
        """
        saved = self.colors.get_chooser_data
        try:
            for error in (AttributeError("no get_chooser_rows"), RuntimeError("no rows")):
                self.colors.get_chooser_data = (
                    lambda error=error: (_ for _ in ()).throw(error))
                gen, lib = self.colors.get_gen_lib_func_colors()
                self.assertEqual(gen, self.colors.DEFAULT_GEN_COLOR)
                self.assertEqual(lib, self.colors.DEFAULT_LIB_COLOR)
        finally:
            self.colors.get_chooser_data = saved

    def test_a_row_that_cannot_be_read_is_minus_one_and_the_default(self):
        """The rows came back; reading a colour out of them raised."""
        saved_rows, saved_color = self.colors.get_chooser_data, self.colors.get_func_color
        self.colors.get_chooser_data = lambda: object()
        self.colors.get_func_color = lambda cri, name: (
            _ for _ in ()).throw(RuntimeError("no colour"))
        try:
            gen, lib = self.colors.get_gen_lib_func_colors()
        finally:
            self.colors.get_chooser_data, self.colors.get_func_color = saved_rows, saved_color
        self.assertEqual(gen, self.colors.DEFAULT_GEN_COLOR)
        self.assertEqual(lib, self.colors.DEFAULT_LIB_COLOR)

    def test_a_row_without_a_color_keeps_the_other_color(self):
        """One of the two colours is missing: the other one is not replaced.

        ``get_func_color()`` answers ``-1`` for a row whose ``attrs`` carry no
        colour (``get_func_colors.py:83``, and the row of a function IDA paints
        with the theme's colour answers the same), and the fallback at
        ``:168-173`` replaces a colour only when *it* is negative.  Round 265
        measured §10's half-taken branches and found these two: the suite had
        only ever made *both* colours fail, so a fallback that overwrote a good
        colour with the default would have passed every test.  §10 said the
        branches it left were "the answer to something that went wrong" or "the
        input the corpus does not contain"; a row with no colour is neither.
        """
        self._chooser_rows(lib_color=-1, user_color=0x00112233)
        gen, lib = self.colors.get_gen_lib_func_colors()
        self.assertEqual(0x00112233, gen, "the readable colour was replaced")
        self.assertEqual(self.colors.DEFAULT_LIB_COLOR, lib)

        self._chooser_rows(lib_color=0x00a0b0c0, user_color=-1)
        gen, lib = self.colors.get_gen_lib_func_colors()
        self.assertEqual(self.colors.DEFAULT_GEN_COLOR, gen)
        self.assertEqual(0x00a0b0c0, lib, "the readable colour was replaced")

    def test_the_chooser_colors_are_used(self):
        self._chooser_rows(lib_color=0x00a0b0c0, user_color=0x00112233)
        gen, lib = self.colors.get_gen_lib_func_colors()
        self.assertEqual(gen, 0x00112233)
        self.assertEqual(lib, 0x00a0b0c0)

    def test_without_rows_the_defaults_are_used(self):
        gen, lib = self.colors.get_gen_lib_func_colors()
        self.assertEqual(gen, self.colors.DEFAULT_GEN_COLOR)
        self.assertEqual(lib, self.colors.DEFAULT_LIB_COLOR)

    def test_a_dark_theme_gets_its_own_library_color(self):
        import pyclassinformer.qtutils as qtutils
        original = qtutils.dark_mode_checker_t.is_dark_mode
        qtutils.dark_mode_checker_t.is_dark_mode = staticmethod(lambda: True)
        try:
            gen, lib = self.colors.get_gen_lib_func_colors()
        finally:
            qtutils.dark_mode_checker_t.is_dark_mode = original
        self.assertEqual(gen, self.colors.DEFAULT_GEN_COLOR)
        self.assertEqual(lib, self.colors.DEFAULT_LIB_COLOR_DARK)
        self.assertNotEqual(self.colors.DEFAULT_LIB_COLOR_DARK,
                            self.colors.DEFAULT_LIB_COLOR)

    def test_a_database_without_library_functions_keeps_the_default(self):
        import image
        image.IMAGE.funcs.pop(0x1000)
        gen, lib = self.colors.get_gen_lib_func_colors()
        self.assertEqual(gen, self.colors.DEFAULT_GEN_COLOR)
        self.assertEqual(lib, self.colors.DEFAULT_LIB_COLOR)

    def test_the_chooser_is_named_by_its_caption_and_not_by_its_object(self):
        """The second argument of ``get_chooser_rows()`` is a caption (round 209).

        ``kernwin.hpp:7462`` declares ``get_chooser_rows(chooser_row_info_vec_t
        *out, const char *chooser_caption, size_t what)``, and
        ``get_chooser_obj()`` beside it (``:7438``) takes a caption too -- so a
        chooser is identified by its title on both sides.  §6 of
        [`docs/inventory.md`](/docs/inventory.md) asked for round after round
        "whether the object ``get_chooser_obj()`` answered" was the right thing
        to pass, and this code has never passed one: the default of
        ``get_chooser_data(chooser="Functions")`` is the title, and no line of
        the package calls ``get_chooser_obj()`` at all.  A question written
        down is not a question asked (round 209).
        """
        import ast
        import ida_kernwin
        calls = []
        real = ida_kernwin.get_chooser_rows

        def recording(cri, chooser, what):
            calls.append((chooser, what))
            return real(cri, chooser, what)

        ida_kernwin.get_chooser_rows = recording
        try:
            self._chooser_rows(0x00ff00, 0x0000ff)
            self.assertIsNotNone(self.colors.get_chooser_data())
        finally:
            ida_kernwin.get_chooser_rows = real
        self.assertEqual([0, ida_kernwin.GCRF_ALL],
                         [what for _chooser, what in calls])
        for chooser, _what in calls:
            self.assertIsInstance(chooser, str,
                                  "get_chooser_rows() was handed a chooser object")
        # ... and the object form is nowhere in the package, so no other call
        # site can pass one
        import os
        objects = []
        root = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "pyclassinformer")
        for name in sorted(os.listdir(root)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(root, name), encoding="utf-8") as handle:
                tree = ast.parse(handle.read(), name)
            for node in ast.walk(tree):
                if (isinstance(node, ast.Attribute)
                        and node.attr == "get_chooser_obj"):
                    objects.append("%s:%d" % (name, node.lineno))
        self.assertEqual([], objects)

    def test_the_chooser_rows_are_read_once_per_call(self):
        """A chooser that returns rows must not make the plugin crash on the
        second request (the vec is filled only once in the mock)."""
        self._chooser_rows(lib_color=0x01, user_color=0x02)
        self.assertEqual(self.colors.get_gen_lib_func_colors(), (0x02, 0x01))
        self.assertEqual(self.colors.get_gen_lib_func_colors(), (0x02, 0x01))


if __name__ == "__main__":
    unittest.main()
