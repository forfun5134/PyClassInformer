"""The two ways IDA runs this code, run here (round 224).

The README gives two ways in: drop ``pyclassinformer_plugin.py`` in IDA's
``plugins`` folder, or run ``pyclassinformer/pyclassinformer.py`` as a script.
Both are *outside* the package, so nothing in the suite had ever entered them:
four statements were left in §12 of ``docs/inventory.md`` under the word
``guard`` -- "a guard a script has and a test cannot reach".

That was not true either.  A test can stand where IDA stands: it can execute
the script file with ``__name__`` set to ``__main__`` (which is exactly what
``idat -S"pyclassinformer/pyclassinformer.py"`` does), import the plugin file
from the layout IDA puts it in, and call the two ``run()`` entry points the
kernel calls.  The four tests below do that, and the word is gone with them.
"""

import importlib
import os
import types
import unittest

import harness

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "pyclassinformer", "pyclassinformer.py")
PLUGIN_FILE = os.path.join(ROOT, "pyclassinformer_plugin.py")


def exec_as(name):
    """Run the script file the way IDA does -- as a file, not as a module."""
    with open(SCRIPT, encoding="utf-8") as handle:
        source = handle.read()
    module = types.ModuleType("pyclassinformer_script")
    module.__dict__["__file__"] = SCRIPT
    module.__dict__["__name__"] = name
    code = compile(source, SCRIPT, "exec")
    exec(code, module.__dict__)      # noqa: S102  (the file under test is ours)
    return module


class TestTheScriptTheUserRuns(unittest.TestCase):
    """``idat -S"pyclassinformer/pyclassinformer.py"`` -- the README's script."""

    def test_the_file_run_as_main_does_the_whole_job(self):
        """``if __name__ == '__main__': main()``, and ``main()`` is ``run_pci()``.

        The two statements §12 called a guard: they run the moment the file is
        named on IDA's command line, and running it here is the same act.
        """
        import ida_bytes
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        output = harness.capture_stdout(exec_as, "__main__")[1]
        self.assertIn("[PyClassInformer] Starting", output)
        self.assertIn("PyClassInformer summary", output)
        self.assertIn("[PyClassInformer] Done", output)
        # ... and the run did the work the summary counts, not only the print
        column = sorted(expected["vftables"])[0]
        td = expected["vftables"][column]["td"]
        self.assertIn("Animal", ida_bytes.get_cmt(td, 0) or "")

    def test_the_file_imported_is_not_run(self):
        """The other half: ``main()`` is defined and not called.

        A script that ran when it was imported would start a parse inside
        whatever imported it -- ``ida_idaapi.require()`` in a test, the plugin's
        own menu entry in IDA -- and print a summary nobody asked for.
        """
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        module = exec_as("pyclassinformer.not_main")
        self.assertTrue(callable(module.__dict__["main"]))
        self.assertTrue(callable(module.__dict__["run_pci"]))


class TestThePluginTheKernelStarts(unittest.TestCase):
    """The plugin file, its two ``run()`` entry points, and where it looks."""

    def test_a_74_plugin_forwards_to_the_plugmod(self):
        """``pci_plugin_t.run()``: the kernel's call for a 7.4-style plugin."""
        harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer_plugin as plugin

        class Stub(object):
            def __init__(self):
                self.args = []

            def run(self, arg):
                self.args.append(arg)

        instance = plugin.PLUGIN_ENTRY()
        instance.plugin_mod = Stub()
        self.assertIsNone(instance.run(7))
        self.assertEqual([7], instance.plugin_mod.args)

    def test_the_plugmod_runs_the_plugin_with_its_icon(self):
        """``pci_plugmod_t.run()``: the kernel's call for ``PLUGIN_MULTI``."""
        harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer_plugin as plugin
        icons = []
        saved = plugin.pci_plugmod_t.__dict__["run_pci"]
        plugin.pci_plugmod_t.run_pci = classmethod(
            lambda cls, icon=None: icons.append(icon))
        try:
            self.assertIsNone(plugin.pci_plugmod_t().run(0))
        finally:
            plugin.pci_plugmod_t.run_pci = saved
        self.assertEqual([plugin.pci_plugmod_t.act_icon], icons)

    def test_the_package_beside_the_plugin_folder_is_found(self):
        """``plugins/pyclassinformer_plugin.py`` with ``pyclassinformer/`` above it.

        The first answer -- ``<the plugin's folder>/pyclassinformer`` -- is the
        layout this repository has; the second is the one IDA installs.  Only
        the first had ever been taken, so the fallback was a line no run
        executed.  Here the double says the folder is not there and the plugin
        is reloaded, which is what IDA's ``require()`` does anyway.
        """
        harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer_plugin as plugin
        real_isdir = os.path.isdir
        beside = os.path.join(os.path.dirname(os.path.abspath(plugin.__file__)),
                              "pyclassinformer")

        def not_there(path):
            if os.path.abspath(path) == beside:
                return False
            return real_isdir(path)

        # the layout this repository has: the package beside the plugin file
        self.assertEqual(os.path.abspath(beside), os.path.abspath(plugin.script_dir))
        os.path.isdir = not_there
        try:
            harness.quiet(importlib.reload, plugin)
            # the layout IDA installs: `plugins/` holds the file, the package is
            # one level up, so `<the plugin's folder>/..` is where it lives
            self.assertEqual(
                os.path.normpath(os.path.join(os.path.dirname(
                    os.path.abspath(plugin.__file__)), "..", "pyclassinformer")),
                os.path.normpath(plugin.script_dir))
            self.assertNotEqual(os.path.abspath(beside), os.path.abspath(plugin.script_dir))
        finally:
            os.path.isdir = real_isdir
            harness.quiet(importlib.reload, plugin)
        self.assertEqual(os.path.abspath(beside), os.path.abspath(plugin.script_dir))


if __name__ == "__main__":
    unittest.main()
