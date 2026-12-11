"""The broad handlers that guard a call of this package's own.

``test_silent_handlers`` asks what a handler *says*; this one asks what it
*guards*.  A handler that catches ``Exception`` is right at a boundary this
code does not own -- an IDAPython call that can raise anything, a file, a JSON
document somebody else wrote -- and it is wrong around this package's own
arithmetic, where the only way it can fire is a bug of ours, a bug that then
disappears into a fallback value.

So the walk finds the handlers where that question is real: ``except
Exception`` whose ``try`` body calls a function this package defines (a bare
name defined in the same module) or a method of ``self``.  Round 210 found
**26** of them, guarding **29** calls, in **10** modules, and the answer to
every one is that the call it guards is a *door*, not a computation:

* the IDA call is right there in the ``try`` body -- the package function the
  handler also calls (``_warn``, ``_failed``) is what runs when IDA answers
  ``False``, not what is being guarded (``body``);
* the IDA call is inside the function being guarded, one level down
  (``function``) -- ``get_chooser_data()`` is ``get_chooser_rows()``,
  ``_get_func_cmt()`` is ``ida_compat.get_func_comment()``;
* the handler is a destructor or a timer callback, which must not raise at all
  (``callback``);
* the handler repairs a record and **re-raises**: nothing is swallowed
  (``repair``).

The four kinds are checked, not asserted: ``body`` needs its anchor in the
handler's own ``try`` body, ``function`` needs it in the source of the named
function of the same module, ``callback`` needs a ``__del__`` or a ``__call__``,
and ``repair`` needs a bare ``raise`` in the handler.  A new broad handler
around package code fails the walk until it is given a row, and a row whose
anchor has moved fails too.

The walk is a syntax-tree walk: it needs no IDA and does not import the
package.  ``ida_compat.<x>()`` calls are deliberately *not* this package
calling itself -- that module is the boundary, and its own handlers are in the
table below like any other.
"""

import ast
import collections
import glob
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

#: the ``try`` body holds the IDA (or file) call itself
BODY = "body"
#: the guarded function is one level down: the anchor is in its source
FUNCTION = "function"
#: a destructor or a timer callback -- it must not raise
CALLBACK = "callback"
#: the handler repairs the record and re-raises
REPAIR = "repair"

KINDS = (BODY, FUNCTION, CALLBACK, REPAIR)

#: anchors that are not IDA calls but a boundary just as external
FILE_ANCHORS = ("json.loads", "open(")

#: an anchor naming one of these is an IDA call
IDA_PREFIXES = ("ida_", "idc.", "idautils.", "ida_compat.", "tif.", "value_repr_t")


def _py_files():
    """Every file the two handler walks read: the package and the plugin."""
    files = sorted(glob.glob(os.path.join(ROOT, "pyclassinformer", "*.py")))
    files.append(os.path.join(ROOT, "pyclassinformer_plugin.py"))
    return files


def _parents(tree):
    """child node -> parent node, so a handler can name its function."""
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    return parent


def _enclosing_function(node, parent):
    """The nearest ``def`` above ``node``, or ``"<module>"``."""
    while node in parent:
        node = parent[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node.name
    return "<module>"


def _source_of_function(tree, source, name):
    """The source of the first ``def name`` of ``tree``, or ``None``."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(source, node)
    return None


def walk():
    """``[(module, function, (guarded, ...))]`` -- one row per handler.

    A handler that guards two calls of this package (``finish_the_load``
    registers the export actions and the port actions in one ``try``) names
    both, because each answer is its own.
    """
    found = []
    for path in _py_files():
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        tree = ast.parse(source)
        parent = _parents(tree)
        defined = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            for handler in node.handlers:
                if not (isinstance(handler.type, ast.Name)
                        and handler.type.id == "Exception"):
                    continue
                guarded = []
                for statement in node.body:
                    for call in ast.walk(statement):
                        if not isinstance(call, ast.Call):
                            continue
                        func = call.func
                        if isinstance(func, ast.Name) and func.id in defined:
                            guarded.append(func.id)
                        elif (isinstance(func, ast.Attribute)
                              and isinstance(func.value, ast.Name)
                              and func.value.id == "self"):
                            guarded.append("self." + func.attr)
                if not guarded:
                    continue
                found.append((os.path.basename(path),
                              _enclosing_function(node, parent),
                              tuple(sorted(set(guarded)))))
    return sorted(found)


def guarded_calls(found):
    """``[(module, function, guarded)]`` -- one row per guarded call."""
    return sorted((module, function, name)
                  for module, function, names in found for name in names)


#: (module, function, guarded call, kind, where, anchor, why)
#:
#: ``where`` is ``None`` for ``callback`` and ``repair``; for ``body`` the
#: anchor is looked for in the handler's own ``try`` body; for ``function`` it
#: is looked for in the source of the named function of the same module.
BROAD = [
    # -- get_func_colors.py: the Functions chooser, read for two colours -----
    ("get_func_colors.py", "get_gen_lib_func_colors", "get_chooser_data",
     FUNCTION, "get_chooser_data", "ida_kernwin.get_chooser_rows",
     "The rows come from get_chooser_rows(), which answers False -- the "
     "handler's other branch -- or raises on an IDA that does not have it."),
    ("get_func_colors.py", "get_gen_lib_func_colors", "get_func_color",
     FUNCTION, "get_genfunc", "ida_funcs.get_func_qty",
     "The user colour is looked up for an address that a walk of IDA's "
     "functions produced, and the row vector compared with it is IDA's too."),
    ("get_func_colors.py", "get_gen_lib_func_colors", "get_genfunc",
     FUNCTION, "get_genfunc", "ida_funcs.get_func_qty",
     "The address is read from IDA's function table; a database with no such "
     "function answers None, and the colour then comes from the theme."),
    ("get_func_colors.py", "get_gen_lib_func_colors", "get_func_color",
     FUNCTION, "get_libfunc", "ida_funcs.get_func_qty",
     "The same lookup for the library colour; a -1 here is what sends both "
     "colours to the theme's own pair below."),
    ("get_func_colors.py", "get_gen_lib_func_colors", "get_libfunc",
     FUNCTION, "get_libfunc", "ida_funcs.get_func_qty",
     "The same walk for the library colour, and the same answer: a colour, "
     "which the plugin works without."),
    # -- ida_compat.py: saving a type, registering an action -----------------
    ("ida_compat.py", "_save_tinfo", "terr_ok",
     BODY, None, "tif.set_named_type",
     "terr_ok() only reads the answer: what raises is set_named_type(), "
     "which is IDA's and which this branch is really about."),
    ("ida_compat.py", "_save_tinfo", "terr_ok",
     BODY, None, "tif.set_named_type",
     "The two-argument form, for an IDA older than the flags: the same call, "
     "the same TypeError this branch exists for."),
    ("ida_compat.py", "_create_struct_typeinf", "terr_ok",
     BODY, None, "tif.set_named_type",
     "The type is saved through IDA's set_named_type() in this backend too, "
     "and a version that refuses the flags is what the second try handles."),
    ("ida_compat.py", "_create_struct_typeinf", "terr_ok",
     BODY, None, "tif.set_named_type",
     "The fallback of that backend: the call without the flags, which an old "
     "kernel answers with a TypeError rather than a code."),
    ("ida_compat.py", "_set_member_type", "build_val_repr",
     FUNCTION, "build_val_repr", "value_repr_t",
     "build_val_repr() builds an IDA value_repr_t: the object, its vtype and "
     "its ri are IDA's, and an older IDA has none of the three."),
    ("ida_compat.py", "register_menu_action", "unregister_menu_action",
     BODY, None, "ida_kernwin.register_action",
     "The registration is IDA's; the unregister that follows it cleans up a "
     "name a previous load left behind and can raise as well."),
    # -- msvc_rtti.py: a symbol a PDB gave, and a descriptor's fields --------
    ("msvc_rtti.py", "class_name_from_vftable_symbol", "from_demangled",
     BODY, None, "ida_name.demangle_name",
     "IDA's demangler is asked for a symbol a PDB wrote; a mangling it cannot "
     "read raises in some versions and answers \"\" in others."),
    ("msvc_rtti.py", "__init__", "signed32",
     BODY, None, "ida_bytes.get_32bit",
     "signed32() is arithmetic on the value the read produced: it is the read "
     "that raises when the descriptor's fields are not where the map says."),
    # -- pci_annotate.py: a type comment ------------------------------------
    ("pci_annotate.py", "set_type_comment", "_failed",
     BODY, None, "tif.set_type_cmt",
     "The comment is written by set_type_cmt() on an IDA type; _failed() is "
     "what the handler calls to count the refusal, not what it guards."),
    # -- pci_port.py: a name, a comment, a document, a file ------------------
    ("pci_port.py", "_ida_owns_name", "name_is_ida_s_own",
     FUNCTION, "name_is_ida_s_own", "ida_compat.name_kind",
     "The database is asked whether the name is its own; a database that "
     "cannot answer falls back to the guess the handler returns."),
    ("pci_port.py", "_method_comment", "_get_func_cmt",
     FUNCTION, "_get_func_cmt", "ida_compat.get_func_comment",
     "Reading a function comment goes through ida_compat, which picks "
     "get_func_cmt_ea() or the deprecated pointer form by version."),
    ("pci_port.py", "read_document", "_object_without_repeats",
     BODY, None, "json.loads",
     "The document is somebody else's text: the hook counts a repeated key, "
     "and json.loads() raises on what is not JSON at all."),
    ("pci_port.py", "save_port", "write_document",
     FUNCTION, "write_document", "open(",
     "The port file is written through open(): a read-only folder raises, and "
     "so does a value the JSON writer cannot serialise."),
    # -- pci_report.py: a report file ---------------------------------------
    ("pci_report.py", "export", "write",
     FUNCTION, "write", "open(",
     "The report is written through open() as well, and the message this "
     "handler prints names the path it could not write."),
    # -- pci_utils.py: the cross-reference fallback of a COL -----------------
    ("pci_utils.py", "get_cols_by_col", "self.get_refs_to",
     FUNCTION, "get_refs_to", "idautils.XrefsTo",
     "The fallback detects a COL by its cross references, and XrefsTo() "
     "raises when the address is not one -- a class with no COL has BADADDR."),
    # -- pyclassinformer.py: docking the two windows -------------------------
    ("pyclassinformer.py", "run_pci", "_warn",
     BODY, None, "ida_kernwin.set_dock_pos",
     "set_dock_pos() answers success and is IDA's; _warn() is what runs when "
     "it answers False, and it is not what the handler guards."),
    ("pyclassinformer.py", "run_pci", "_warn",
     BODY, None, "ida_kernwin.set_dock_pos",
     "The second of the two docks, guarded on its own so that a failure of "
     "the floating step cannot cost the docking to the Functions tab."),
    # -- qtutils.py: a destructor -------------------------------------------
    ("qtutils.py", "__del__", "self.unhook",
     CALLBACK, None, None,
     "A destructor must not raise: this unhooks a UI_Hooks while IDA may "
     "already be shutting down."),
    # -- pyclassinformer_plugin.py: a callback, a destructor, two loads ------
    ("pyclassinformer_plugin.py", "__call__", "self.tick",
     CALLBACK, None, None,
     "A timer callback that raises is a timer IDA keeps calling; the handler "
     "forgets the timer and says why instead."),
    ("pyclassinformer_plugin.py", "__del__", "self.term",
     CALLBACK, None, None,
     "The plugmod's destructor, which runs while IDA shuts down -- the reason "
     "round 113 gives for this handler."),
    ("pyclassinformer_plugin.py", "finish_the_load", "self.attach_to_menu_and_toolbar",
     FUNCTION, "attach_to_menu_and_toolbar", "ida_compat.register_menu_action",
     "Registering a menu entry is IDA's, through ida_compat, which reads both "
     "of register_action()'s and attach_action_to_menu()'s answers."),
    ("pyclassinformer_plugin.py", "finish_the_load", "_load_export_actions",
     FUNCTION, "_load_export_actions", "ida_idaapi.require",
     "The export actions are imported and registered here; a failure must not "
     "cost the plugin's own entries, which the message says."),
    ("pyclassinformer_plugin.py", "finish_the_load", "_load_port_actions",
     FUNCTION, "_load_port_actions", "ida_idaapi.require",
     "The two port actions are registered the same way, for the same reason."),
    ("pyclassinformer_plugin.py", "init", "self.finish_the_load",
     REPAIR, None, None,
     "The load's record is repaired and the exception re-raised: nothing is "
     "swallowed, which is round 129's rule for a load that stops."),
]


class TestTheBroadHandlers(unittest.TestCase):
    """A broad ``except`` in this package is at a door, and this is the proof."""

    @classmethod
    def setUpClass(cls):
        cls.walked = walk()
        cls.sources = {}
        for path in _py_files():
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
            cls.sources[os.path.basename(path)] = (ast.parse(text), text)

    def test_the_walk_finds_the_rows(self):
        self.assertEqual(guarded_calls(self.walked),
                         sorted((module, function, guarded)
                                for module, function, guarded, _kind, _where,
                                _anchor, _why in BROAD),
                         "the broad handlers around this package's own calls "
                         "changed; give the new one a row and an anchor")

    def test_every_row_is_a_kind(self):
        for row in BROAD:
            self.assertIn(row[3], KINDS, row[:3])

    def test_every_row_has_a_reason(self):
        for module, function, guarded, _kind, _where, _anchor, why in BROAD:
            self.assertGreaterEqual(len(why.split()), 8,
                                    "{} {} {} has no sentence saying why it "
                                    "may catch everything".format(module,
                                                                  function,
                                                                  guarded))
            self.assertTrue(why.endswith("."), (module, function, guarded))

    def test_every_anchor_is_a_door(self):
        for module, function, guarded, kind, _where, anchor, _why in BROAD:
            if kind in (CALLBACK, REPAIR):
                self.assertIsNone(anchor, (module, function))
                continue
            self.assertTrue(anchor.startswith(IDA_PREFIXES) or anchor in FILE_ANCHORS,
                            "{} {} {} names {} as its door, and that is neither "
                            "an IDA call nor a file".format(module, function,
                                                            guarded, anchor))

    def test_the_anchor_is_where_the_row_says_it_is(self):
        for module, function, guarded, kind, where, anchor, _why in BROAD:
            tree, text = self.sources[module]
            if kind == BODY:
                body = self._try_body(tree, text, function, guarded)
                self.assertIn(anchor, body,
                              "{}.{}: {} is not in the try body around "
                              "{}".format(module, function, anchor, guarded))
            elif kind == FUNCTION:
                source = _source_of_function(tree, text, where)
                self.assertIsNotNone(source, "{}: no def {}".format(module, where))
                self.assertIn(anchor, source,
                              "{}: {} is not in {}".format(module, anchor, where))
            elif kind == CALLBACK:
                self.assertIn(function, ("__del__", "__call__"),
                              "{}.{} is no callback".format(module, function))
            elif kind == REPAIR:
                self.assertTrue(self._raises(tree, function, guarded),
                                "{}.{} re-raises nothing".format(module, function))

    def test_the_counts_the_documentation_states(self):
        """``docs/inventory.md`` §8 and item 165 say how many there are."""
        with open(os.path.join(ROOT, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            doc = handle.read()
        # the sentence is prose, so it wraps: compare it with the text flattened
        flat = " ".join(doc.split())
        modules = sorted({module for module, _, _ in self.walked})
        needle = ("{} handlers that catch everything around a call of this "
                  "package's own, guarding {} calls, in {} modules".format(
                      len(self.walked), len(guarded_calls(self.walked)),
                      len(modules)))
        self.assertTrue(needle in flat,
                        "docs/inventory.md does not say: " + needle)
        kinds = collections.Counter(row[3] for row in BROAD)
        for kind in KINDS:
            counted = "**{}** ({} call".format(kind, kinds[kind])
            self.assertTrue(counted in flat,
                            "§8 does not say: " + counted)

    def test_every_module_is_read(self):
        """A handler in a module the walk skips would be a handler nobody sees."""
        walked = {module for module, _, _ in self.walked}
        self.assertEqual(len(walked), 10)
        self.assertIn("pyclassinformer_plugin.py", walked)

    # -- the helpers ----------------------------------------------------

    def _handler(self, tree, guarded):
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            for handler in node.handlers:
                if not (isinstance(handler.type, ast.Name)
                        and handler.type.id == "Exception"):
                    continue
                names = set()
                for statement in node.body:
                    for call in ast.walk(statement):
                        if not isinstance(call, ast.Call):
                            continue
                        func = call.func
                        if isinstance(func, ast.Name):
                            names.add(func.id)
                        elif (isinstance(func, ast.Attribute)
                              and isinstance(func.value, ast.Name)
                              and func.value.id == "self"):
                            names.add("self." + func.attr)
                if guarded in names:
                    return node, handler
        self.fail("no handler around {}".format(guarded))

    def _try_body(self, tree, text, function, guarded):
        node, _ = self._handler(tree, guarded)
        return "\n".join(ast.get_source_segment(text, statement) or ""
                         for statement in node.body)

    def _raises(self, tree, function, guarded):
        _, handler = self._handler(tree, guarded)
        return any(isinstance(node, ast.Raise) and node.exc is None
                   for node in ast.walk(handler))


if __name__ == "__main__":
    unittest.main()
