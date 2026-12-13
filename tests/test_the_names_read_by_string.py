"""The names the package asks for by string, and whether the model has them.

``getattr(ida_kernwin, "get_action_label", None)`` is a name the *parser* cannot
see as a use of ``ida_kernwin.get_action_label``: it is a string, and the two
walks that compare the package's names against the SDK read attribute access.
So a name read this way can be one the model does not define, and the suite
would take the fallback forever without saying so (round 248).

Round 248 read the package for these strings: 29 static names on an imported
``ida_*`` module, every one of them defined by the model, and two families of
dynamic ones -- the registry key of `ida_compat`, and the ``"CHCOL_" + name``
of a chooser column.  The obsolete spellings are part of the answer rather than
an exception to it: 9.5 marks the four dirtree bits ``OBSOLETE_*``
(kernwin.hpp:3258-3274) and the Python layer re-exports them under the names
this plugin uses (pywraps/py_kernwin_choose.py:443-454), which is why
``chcol("INODENAME")`` answers 0x400000 here and on IDA and not the fallback.
"""

import ast
import os
import unittest

import harness

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOCK = os.path.join(ROOT, "tests", "mock_ida")
PACKAGE = [os.path.join(ROOT, "pyclassinformer_plugin.py")] + sorted(
    os.path.join(ROOT, "pyclassinformer", name)
    for name in os.listdir(os.path.join(ROOT, "pyclassinformer"))
    if name.endswith(".py"))

#: The built names, by shape.  A name built at run time cannot be compared with
#: the model, so each place that builds one is written here with what it builds:
#: the plugin's own keys on `ida_kernwin` (five constants, every one of them
#: `"_pyclassinformer_..."`, so they are this plugin's and not IDA's), the
#: `"CHCOL_"` column-flag family, the `("", "OBSOLETE_")` spelling pair of
#: `mc_tree`, and the `DTE_*` family `dirtree_utils` reads out of `dir()`.
BUILT = ('_MENU_ANSWER', '_PLUGIN_OBJECT', '_OWNER', '_WATCH', '_REGISTRY',
         '"CHCOL_" + name', 'prefix + name', 'getattr(ida_dirtree, name, None)')


def mock_names():
    """``{module: set of the names it defines}`` -- the model under test."""
    table = {}
    for name in sorted(os.listdir(MOCK)):
        if not name.endswith(".py"):
            continue
        with open(os.path.join(MOCK, name), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        names = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.Assign):
                names.update(target.id for target in node.targets
                             if isinstance(target, ast.Name))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names.add(node.target.id)
        table[name[:-3]] = names
    return table


def reads(path=None):
    """``[(file, line, module, name or None)]`` -- every string read of a name.

    ``None`` is a read whose name is built (the two families in `DYNAMIC`).
    """
    found = []
    for source in ([path] if path else PACKAGE):
        with open(source, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("ida_"):
                        imported.add(alias.asname or alias.name)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if getattr(node.func, "id", None) not in ("getattr", "hasattr"):
                continue
            if not node.args or not (isinstance(node.args[0], ast.Name)
                                     and node.args[0].id in imported):
                continue
            second = node.args[1] if len(node.args) > 1 else None
            name = None
            if isinstance(second, ast.Constant) and isinstance(second.value, str):
                name = second.value
            found.append((os.path.relpath(source, ROOT), node.lineno,
                          node.args[0].id, name))
    return found


class TestTheNamesReadByString(unittest.TestCase):
    """Every one of them is the model's, and the dynamic ones are two families."""

    def test_every_static_name_is_one_the_model_defines(self):
        table = mock_names()
        missing = []
        counted = 0
        for where, line, module, name in reads():
            if name is None:
                continue
            counted += 1
            if name not in table.get(module, set()):
                missing.append("%s:%d reads %s.%s" % (where, line, module, name))
        self.assertEqual([], missing,
                         "a name the model does not define, so the suite takes "
                         "the fallback: " + repr(missing))
        self.assertGreaterEqual(counted, 25,
                                "the walk stopped finding the string reads")

    def test_every_built_name_is_one_the_package_owns(self):
        """A built name escapes the walk, so its shape is held here instead."""
        built = [(where, line) for where, line, _module, name in reads()
                 if name is None]
        self.assertEqual(10, len(built), "the built reads have changed: %r" % (built,))
        for where, line in built:
            with open(os.path.join(ROOT, where), encoding="utf-8") as handle:
                text = handle.read().split("\n")[line - 1]
            self.assertTrue(any(shape in text for shape in BUILT),
                            "%s:%d builds a name no test accounts for: %s"
                            % (where, line, text.strip()))

    def test_the_keys_the_plugin_keeps_are_its_own(self):
        """Five constants, and every one of them starts `_pyclassinformer`.

        They are names the plugin writes onto the module it imports -- the entry
        object, the menu's answer, the watch, the registry -- and a package that
        read an *IDA* name this way would be invisible to the walks.
        """
        harness.reset_modules()
        import pyclassinformer_plugin as plugin
        import pyclassinformer.ida_compat as ida_compat
        for name in ("_MENU_ANSWER", "_PLUGIN_OBJECT", "_OWNER", "_WATCH"):
            value = getattr(plugin, name)
            self.assertIsInstance(value, str, name)
            self.assertTrue(value.startswith("_pyclassinformer"), (name, value))
        self.assertTrue(ida_compat._REGISTRY.startswith("_pyclassinformer"))

    def test_the_obsolete_spellings_are_the_ones_the_python_layer_exports(self):
        """9.5's `OBSOLETE_*` bits, and the historical names beside them.

        ``kernwin.hpp:3258-3274`` marks the four dirtree bits obsolete, and
        `pywraps/py_kernwin_choose.py:443-454` re-exports every one of them
        under the name the plugin uses, ``CHCOL_INODENAME`` included.  A model
        that had only the ``OBSOLETE_`` spelling would answer the fallback and
        no test would say so.
        """
        harness.reset_modules()
        import ida_kernwin
        pairs = {"CHCOL_INODENAME": "OBSOLETE_CHCOL_INODENAME",
                 "CH_HAS_DIRTREE": "OBSOLETE_CH_HAS_DIRTREE",
                 "CH_TM_FULL_TREE": "OBSOLETE_CH_TM_FULL_TREE",
                 "CH_NON_PERSISTED_TREE": "OBSOLETE_CH_NON_PERSISTED_TREE"}
        for historical, obsolete in pairs.items():
            self.assertEqual(getattr(ida_kernwin, obsolete),
                             getattr(ida_kernwin, historical), historical)
        self.assertEqual(0x00400000, ida_kernwin.CHCOL_INODENAME)

    def test_a_column_flag_asked_for_by_name_answers_the_models_number(self):
        """The behaviour behind the walk: `chcol()` does not take the default."""
        harness.reset_modules()
        import pyclassinformer.ida_compat as ida_compat
        import ida_kernwin
        ida_compat.reset_cache()
        self.assertEqual(ida_kernwin.CHCOL_INODENAME, ida_compat.chcol("INODENAME"))
        self.assertNotEqual(0, ida_compat.chcol("INODENAME"),
                            "the fallback was taken: the model has no name here")
        self.assertEqual(7, ida_compat.chcol("NO_SUCH_TYPE", 7))
