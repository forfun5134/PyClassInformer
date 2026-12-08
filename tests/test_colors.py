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

    def test_the_chooser_rows_are_read_once_per_call(self):
        """A chooser that returns rows must not make the plugin crash on the
        second request (the vec is filled only once in the mock)."""
        self._chooser_rows(lib_color=0x01, user_color=0x02)
        self.assertEqual(self.colors.get_gen_lib_func_colors(), (0x02, 0x01))
        self.assertEqual(self.colors.get_gen_lib_func_colors(), (0x02, 0x01))


if __name__ == "__main__":
    unittest.main()
