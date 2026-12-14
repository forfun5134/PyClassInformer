"""The six walks ``docs/inventory.md`` is written from, as a check.

Round 163 wrote that file by walking the source four ways -- the comments that
admit something, the syntax tree, the call graph, the literals that bound
behaviour -- and reading every hit.  A walk a person runs once is a paragraph;
the same walk as a script is a gate, and round 166 is the four walks with the
answers written down:

``bodies``
    every function or method whose whole body does nothing -- ``pass``, a bare
    ``return``, an empty container or a constant -- is a value no SDK line
    documents unless someone says why it is the right one.

``parameters``
    every parameter of every function that is never read.  ``self`` and ``cls``
    are not parameters here.  An argument the API hands over is fine; an
    argument this code accepts and forgets is a call that will be made again.

``comments``
    every ``#`` comment (not a docstring: a docstring is documentation) that
    carries one of the words an admission is made with -- TODO, FIXME, HACK,
    XXX, "guess", "probably", "may be", "workaround", "untested".

``literals``
    every integer *default argument* that bounds something -- the shape most of
    the hard-coded numbers of §5 have -- and, since round 196, every integer an
    ``if``/``while``/``assert`` **compares** something with, which is where a
    bound decides a branch.  ``-1``/``0``/``1`` (none, off, on) and the colour
    defaults (``0xffffffe9`` and up) are not bounds.

``strings``
    every string literal that is *compared* in two places or more.  One
    comparison is a local test; two are a word that travels between functions --
    the vocabulary of ``library_state()``, of ``menu_state()``, of the port's
    verdicts -- and a word that travels is a word a typo can break on one side
    only.

``reach``
    every function, method and class whose name no line of the package reads,
    by name or as an attribute.  That is the call graph of round 163's fourth
    walk, as a check: a callback IDA calls by name, a protocol method Python
    calls, and a name nothing calls at all look the same to a grep, and only
    the answer tells them apart.

Every finding must be in ``ACCOUNTED`` with a reason, and the reason must be a
sentence of ``docs/inventory.md`` -- outside the block this script writes --
so the file cannot lose the explanation of something it once contained.  A
finding that is no longer found, and an entry whose sentence is gone, are both
errors: the list may neither grow nor shrink in silence.

The numbers are printed, and compared with the block in §9 of the document:

    python3 tools/inventory_check.py counts             # check the block
    python3 tools/inventory_check.py counts --update    # write the block

Three commands measure a *run* rather than the source, and each takes the
coverage JSON of one (the same three lines, see §3, §10 and §12 of the document):

    python3 tools/inventory_check.py executed --coverage /tmp/cov.json
    python3 tools/inventory_check.py branches --coverage /tmp/cov.json --update
    python3 tools/inventory_check.py missed --coverage /tmp/cov.json --update
"""

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tokenize

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(REPO, "docs", "inventory.md")
#: the numbered section the block lives in, and the markers around it
BEGIN = "<!-- inventory_check:begin -- written by `inventory_check.py counts --update`, checked by `inventory_check.py counts` -->"
END = "<!-- inventory_check:end -->"
#: the same pair around §10's table, which needs a coverage run to write
BRANCHES_BEGIN = ("<!-- branches:begin -- written by `inventory_check.py branches "
                  "--update --coverage <json>`, checked by `inventory_check.py "
                  "branches` -->")
BRANCHES_END = "<!-- branches:end -->"
#: and around §12's table of the statements no run executes
#: the pair around §10's per-branch table: one row per arc the run did not take
BRANCH_ROWS_BEGIN = ("<!-- branch-rows:begin -- written by `inventory_check.py "
                     "branches --update --coverage <json>`, checked by "
                     "`inventory_check.py branches --coverage <json>` -->")
BRANCH_ROWS_END = "<!-- branch-rows:end -->"
MISSED_BEGIN = ("<!-- missed:begin -- written by `inventory_check.py missed "
                "--update --coverage <json>`, checked by `inventory_check.py "
                "missed` -->")
MISSED_END = "<!-- missed:end -->"

KINDS = ("bodies", "parameters", "comments", "literals", "strings", "reach")

#: a string compared this many times is a word that travels between functions
TRAVELLING = 2

#: the words an admission is made with, as ``str.lower()`` finds them.  Round
#: 194 added three: ``might``, ``i think`` and ``sometimes`` are how five of the
#: comments in the parser admit the same thing the other words do -- that the
#: code is guessing about the file in front of it
ADMITS = ("todo", "fixme", "hack", "xxx", "guess", "probably", "may be",
          "workaround", "untested", "might", "i think", "sometimes")

#: integers that are a state and not a bound: none, off, on
NOT_A_BOUND = (-1, 0, 1)
#: a default at or above this is a colour (``0xffffffe9``), not a bound
FIRST_COLOUR = 0xff000000


# --------------------------------------------------------------------------
# the walks
# --------------------------------------------------------------------------
def sources(root):
    """The package's modules and the file IDA loads, sorted."""
    package = os.path.join(root, "pyclassinformer")
    paths = [os.path.join(package, name) for name in sorted(os.listdir(package))
             if name.endswith(".py")]
    plugin = os.path.join(root, "pyclassinformer_plugin.py")
    if os.path.exists(plugin):
        paths.append(plugin)
    return paths


def relative(root, path):
    """``pyclassinformer/pci_port.py``, however the path was built."""
    return os.path.relpath(path, root).replace(os.sep, "/")


def owner_names(tree):
    """Map every node to the dotted name of the function/class that holds it."""
    names = {}

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.ClassDef)):
                name = prefix + child.name
                names[child] = name
                walk(child, name + ".")
            else:
                names[child] = prefix.rstrip(".")
                walk(child, prefix)

    walk(tree, "")
    return names


def _nothing(value):
    """Is this return value "nothing" (``None``, a constant, an empty thing)?"""
    if value is None:
        return True
    if isinstance(value, ast.Constant):
        # ``1 == True`` in Python, so a bool is matched before a number is
        if value.value is None or isinstance(value.value, bool):
            return True
        return value.value in (0, 0.0, "")
    if isinstance(value, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        return not (value.keys if isinstance(value, ast.Dict) else value.elts)
    return False


def _does_nothing(statements):
    return all(isinstance(stmt, ast.Pass)
               or (isinstance(stmt, ast.Return) and _nothing(stmt.value))
               for stmt in statements)


def _body_without_docstring(node):
    body = list(node.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value,
                                                             ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return body


def _functions(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def walk_bodies(root):
    """``{key: line}``: functions whose whole body does nothing."""
    found = {}
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        names = owner_names(tree)
        for node in _functions(tree):
            body = _body_without_docstring(node)
            if body and _does_nothing(body):
                found[("bodies", relative(root, path), names.get(node, ""))] = \
                    node.lineno
    return found


def walk_parameters(root):
    """``{key: line}``: parameters that are never read."""
    found = {}
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        names = owner_names(tree)
        for node in _functions(tree):
            arguments = [a.arg for a in node.args.args + node.args.kwonlyargs]
            read = {child.id for child in ast.walk(node)
                    if isinstance(child, ast.Name)
                    and isinstance(child.ctx, ast.Load)}
            for argument in arguments:
                if argument in ("self", "cls") or argument in read:
                    continue
                found[("parameters", relative(root, path), names.get(node, ""),
                       argument)] = node.lineno
    return found


def walk_comments(root):
    """``{key: line}``: ``#`` comments carrying the word of an admission."""
    found = {}
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            try:
                tokens = list(tokenize.generate_tokens(handle.readline))
            except (tokenize.TokenError, IndentationError):
                continue
        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            if not any(word in token.string.lower() for word in ADMITS):
                continue
            words = " ".join(token.string.lstrip("#:").split()[:6])
            found[("comments", relative(root, path), words)] = token.start[0]
    return found


def _is_a_bound(value):
    """Is this a number the walk reports: not a state, not a colour?"""
    return (isinstance(value, int) and not isinstance(value, bool)
            and value not in NOT_A_BOUND and value < FIRST_COLOUR)


def walk_literals(root):
    """``{key: line}``: the numbers that bound something.

    Two shapes: an integer default argument (a caller may pass another value,
    and the default is the bound), and an integer a comparison holds something
    to (the bound is decided inside the function).  The second shape was outside
    every walk until round 196: ``len(signature) > 3`` and ``msize == 4`` are
    bounds and facts that a reader greps for and no table asked about, exactly
    like the module constants round 195 found.
    """
    found = {}
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        tree = ast.parse(text, path)
        names = owner_names(tree)
        for node in _functions(tree):
            arguments = node.args
            pairs = list(zip(arguments.args[len(arguments.args)
                                            - len(arguments.defaults):],
                             arguments.defaults))
            pairs += [(a, d) for a, d in zip(arguments.kwonlyargs,
                                             arguments.kw_defaults) if d is not None]
            for argument, default in pairs:
                if not isinstance(default, ast.Constant):
                    continue
                if not _is_a_bound(default.value):
                    continue
                found[("literals", relative(root, path), names.get(node, ""),
                       "argument " + argument.arg)] = default.lineno
            for compare in ast.walk(node):
                if not isinstance(compare, ast.Compare):
                    continue
                if not any(isinstance(side, ast.Constant) and _is_a_bound(side.value)
                           for side in compare.comparators):
                    continue
                segment = ast.get_source_segment(text, compare) or "a comparison"
                key = ("literals", relative(root, path), names.get(node, ""),
                       " ".join(segment.split()))
                found.setdefault(key, compare.lineno)
    return found


def walk_strings(root):
    """``{key: line}``: string literals compared in two places or more."""
    seen = {}
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare):
                continue
            for other in [node.left] + list(node.comparators):
                if not isinstance(other, ast.Constant) or \
                        not isinstance(other.value, str):
                    continue
                value = other.value
                if value in ("", "__main__"):
                    continue
                seen.setdefault(value, []).append((relative(root, path),
                                                  node.lineno))
    found = {}
    for value, places in seen.items():
        if len(places) < TRAVELLING:
            continue
        first_path, first_line = places[0]
        found[("strings", first_path, repr(value))] = first_line
    return found


def _reads(root):
    """Every name the package reads, by name or as an attribute."""
    names, attributes = set(), set()
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                attributes.add(node.attr)
    return names, attributes


def walk_reach(root):
    """``{key: line}``: definitions no line of the package reads."""
    names, attributes = _reads(root)
    found = {}
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        owners = owner_names(tree)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                continue
            if node.name in names or node.name in attributes:
                continue
            found[("reach", relative(root, path), owners.get(node, ""))] = \
                node.lineno
    return found


WALKS = {"bodies": walk_bodies, "parameters": walk_parameters,
         "comments": walk_comments, "literals": walk_literals,
         "strings": walk_strings, "reach": walk_reach}


def findings(root=None):
    """``{key: line}`` of every hit of every walk."""
    found = {}
    for walk in WALKS.values():
        found.update(walk(root or REPO))
    return found


# --------------------------------------------------------------------------
# the answers
# --------------------------------------------------------------------------
def _vftable(reason):
    return dict.fromkeys([
        ("bodies", "pyclassinformer/msvc_rtti.py", "SymbolVftable.flags"),
        ("bodies", "pyclassinformer/msvc_rtti.py", "SymbolVftable.flag_names"),
        ("bodies", "pyclassinformer/msvc_rtti.py", "SymbolVftable.nb_bases"),
        ("bodies", "pyclassinformer/msvc_rtti.py", "SymbolVftable.bca_skipped"),
        ("bodies", "pyclassinformer/msvc_rtti.py", "SymbolVftable.bases"),
        ("bodies", "pyclassinformer/msvc_rtti.py", "SymbolVftable.paths"),
        ("bodies", "pyclassinformer/msvc_rtti.py",
         "SymbolVftable.get_paths_by_offset"),
        ("bodies", "pyclassinformer/msvc_rtti.py",
         "SymbolVftable.get_hierarchy_order"),
    ], reason)


def _actions(reason, owners):
    return dict.fromkeys([("parameters", owner[0], owner[1], "ctx")
                          for owner in owners], reason)


#: every finding, with the sentence of ``docs/inventory.md`` that answers it.
#: The sentence must be in the document *outside* the block this script writes.
ACCOUNTED = {}

ACCOUNTED.update({
    ("bodies", "pyclassinformer/mc_tree.py", "my_dirspec_t.get_attrs"):
        "A folder is a class name and a row is a method name, so the answer is "
        "the empty ``qstring`` the SDK declares (dirtree.hpp:146).",
    ("bodies", "pyclassinformer/mc_tree.py", "my_dirspec_t.unlink_inode"):
        "The SDK's own body marks the parameter unused -- ``{ qnotused(inode); "
        "}`` (dirtree.hpp:156) -- and this dirspec owns no resource: an inode "
        "*is* its position in ``inodes``.",
    ("bodies", "pyclassinformer/mc_tree.py", "mc_tree_t.OnRefresh"):
        "``None`` is the SDK's own answer -- ``return None # call standard "
        "refresh`` (choose.py:121-123) -- and the rows are built once, in "
        "``__init__()``.",
})

ACCOUNTED.update(_vftable(
    "A vftable that only a symbol names has no RTTI to read, so every property "
    "of the stand-in answers \"not there\" and one renderer handles both kinds "
    "of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI "
    "lines)."))

ACCOUNTED.update({
    ("bodies", "pyclassinformer/pci_chooser.py", "pci_chooser_t.OnInit"):
        "The SDK's own example returns ``True`` from ``OnInit()`` "
        "(examples/ui/tabular_views/custom/choose.py:80-82): the callback is "
        "optional and this list is complete as soon as it is built.",
})

ACCOUNTED.update({
    # --- the arguments IDA's own interfaces hand over --------------------
    ("parameters", "pyclassinformer/mc_tree.py", "my_dirspec_t.get_name",
     "flags"):
        "The flags are the dirtree API's ``name_flags`` (dirtree.hpp:131-132, "
        "the declaration at :134-137) and the name does not depend on them.",
    ("parameters", "pyclassinformer/mc_tree.py", "my_dirspec_t.get_attrs",
     "inode"):
        "The dirtree API passes the inode (dirtree.hpp:146); the attributes of "
        "a folder do not depend on which entry is asked about.",
    ("parameters", "pyclassinformer/mc_tree.py", "my_dirspec_t.unlink_inode",
     "inode"):
        "The dirtree API passes the inode (dirtree.hpp:156); nothing is freed "
        "here, so which one it is cannot matter.",
    ("parameters", "pyclassinformer/mc_tree.py", "mc_tree_t.OnRefresh", "sel"):
        "The chooser API passes the selection (py_kernwin_choose.py:385) and "
        "this list is rebuilt from the parse, not from the selection.",
    ("parameters", "pyclassinformer/pci_config_form.py", "pci_form_t.OnFormChange",
     "fid"):
        "The form API passes the field id; the two rules of this form -- the "
        "answers of the last run, and what \"report only\" hides -- do not "
        "depend on which field changed.",
    ("parameters", "pyclassinformer_plugin.py", "pci_plugmod_t.run", "arg"):
        "``plugmod_t.run()`` is IDA's plugin entry (py_idaapi.py:470) and this "
        "plugin takes no argument: the options come from its dialog.",
    # --- the stand-in's signature is the locator's ----------------------
    ("parameters", "pyclassinformer/msvc_rtti.py",
     "SymbolVftable.get_paths_by_offset", "offset"):
        "The real locator reads the offset; a vftable that only a symbol names "
        "has no base class array to read it from, and the signature is the one "
        "the renderers call.",
    ("parameters", "pyclassinformer/msvc_rtti.py",
     "SymbolVftable.get_owner_name", "vftables"):
        "The real locator is handed the vftable list to choose from; here the "
        "symbol already names the owning class, so there is nothing to choose.",
})

ACCOUNTED.update(_actions(
    "``action_handler_t.activate()``/``update()`` are handed the context of the "
    "widget the action was invoked from (kernwin.hpp:5030, :5042); none of "
    "these actions asks the widget anything, so the context is not read.",
    [("pyclassinformer/pci_chooser.py", "export_action_t.activate"),
     ("pyclassinformer/pci_chooser.py", "export_action_t.update"),
     ("pyclassinformer/pci_chooser.py", "filter_action_t.activate"),
     ("pyclassinformer/pci_chooser.py", "filter_action_t.update"),
     ("pyclassinformer/pci_port.py", "port_action_t.activate"),
     ("pyclassinformer/pci_port.py", "port_action_t.update"),
     ("pyclassinformer_plugin.py", "pci_plugin_t.exec_pci_action.activate"),
     ("pyclassinformer_plugin.py", "pci_plugin_t.exec_pci_action.update")]))

ACCOUNTED.update({
    # --- the literals ---------------------------------------------------
    ("literals", "pyclassinformer/pci_utils.py", "get_vtbl_methods",
     "argument max_entries"):
        "The slots read from one vftable; at the bound the walk stops and the "
        "report line says \"cut at 8192 slots\".",
    ("literals", "pyclassinformer/pci_utils.py", "utils.get_strlit", "argument max_len"):
        "The bytes of one mangled class name; at the bound the string is not "
        "returned and the warning says how long it was.",
    ("literals", "pyclassinformer/pci_utils.py", "utils.get_strlen", "argument max_len"):
        "The same bound for the length, and the same warning.",
    ("literals", "pyclassinformer/qtutils.py", "get_widget", "argument max_try"):
        "How many parents are walked up a widget; at the bound the caller gets "
        "``None``, which \"the widget is not there\" already means.",
    ("literals", "pyclassinformer/qtutils.py", "get_qmain_window", "argument max_try"):
        "The same walk to the main window, with the same answer at the bound.",
    ("literals", "pyclassinformer/pci_port.py", "describe_unmatched", "argument limit"):
        "How many unmatched names one sentence lists; at the bound the line "
        "says how many are left out (``and N more``).",
    ("literals", "pyclassinformer/qtutils.py",
     "dark_mode_checker_t._is_dark_mode", "argument threshold"):
        "A brightness threshold, not a bound on anything the database says: a "
        "colour whose three channels are all below it is the dark one.",
    ("literals", "pyclassinformer_plugin.py", "pci_plugin_t.put_the_entries_back",
     "argument attempts"):
        "How often the entries of a load that IDA did not draw are put back; a "
        "pass that leaves the same count ends the loop early, and a step that "
        "raises is said once.",
})

ACCOUNTED.update({
    # --- the numbers a comparison holds something to (round 196) ---------
    ("literals", "pyclassinformer/ida_compat.py", "_create_struct_typeinf",
     "msize == 4"):
        "A 4-byte member is an ``int`` and a wider one a ``__int64``: ``msize`` "
        "comes from the same table ``compute_layout()`` reads, so the 4 is a "
        "reading of that table and not a second decision.",
    ("literals", "pyclassinformer/msvc_rtti.py", "fallback_type_name",
     "len(s) > 3"):
        "The shortest mangled name that still has one: ``?A`` (the kind) plus a "
        "character, so ``.?AVX`` is the first worth stripping and anything "
        "shorter is left as it is rather than turned into an empty name.",
    ("literals", "pyclassinformer/pci_port.py", "format_counters",
     "len(entry) > 2"):
        "A counter row is ``(key, singular, many)``: three parts is the shape "
        "this module writes, and a two-part row has one spelling for both "
        "counts rather than a missing one.",
    ("literals", "pyclassinformer/pci_port.py", "slot_signature",
     "len(signature) > 3"):
        "``@Z`` is the terminator alone and says nothing about the method, "
        "while the shortest real signature (``@UEAAXXZ``) is eight: the 3 is "
        "the boundary the comment above the line explains, and the empty "
        "answer means \"cannot tell\".",
    ("literals", "pyclassinformer/pci_utils.py", "get_offset_ptr",
     "off_size == 2"):
        "``off_size`` is ``1 << (bitness + 1)``, so 2 is a 16-bit segment and "
        "its offset is a word -- the width is read off the segment and not "
        "chosen here (segment.hpp:228-232: 0=16bit, 1=32bit, 2=64bit).",
    ("literals", "pyclassinformer/pci_utils.py", "get_offset_ptr",
     "off_size == 4"):
        "The same reading for a 32-bit segment: four bytes, ``get_dword()``.",
    ("literals", "pyclassinformer/pci_utils.py", "get_offset_ptr",
     "off_size == 8"):
        "The same reading for a 64-bit segment: eight bytes, ``get_qword()``.",
    ("literals", "pyclassinformer/pci_utils.py", "utils.__init__",
     "seg0.bitness == 2"):
        "The SDK's own ``is_64bit`` is exactly this test -- ``return bitness_ "
        "== 2`` (segment.hpp:232) -- so the 2 is the header's numbering "
        "(0=16bit, 1=32bit, 2=64bit, :228-232) and not a count of bytes.",
    ("literals", "pyclassinformer/pci_utils.py", "utils.get_col_bases",
     "len(col_offs) < 2"):
        "One vftable means single inheritance with one subobject: every path "
        "of the base-class array is that one base's, which is why it is "
        "appended before the ``mdisp`` test can speak.",
    ("literals", "pyclassinformer/qtutils.py", "_import_qt",
     "ida_sdk_version() < 920"):
        "IDA 9.2 is where PySide6 arrived, so it decides which binding is "
        "tried first; §5 has the row, because the same number is the one the "
        "ImportError fallback is ordered by.",
    ("literals", "pyclassinformer/qtutils.py", "get_qver", "len(parts) < 2"):
        "A Qt version has at least two numbers and Qt's ``qVersion`` may "
        "write one (\"5\"), so the second is padded with 0 instead of raising "
        "an ``IndexError`` on the tuple this function promises.",
})

ACCOUNTED.update({
    # --- the comments ---------------------------------------------------
    ("comments", "pyclassinformer/method_classifier.py", "-- a name prefix is a"):
        "A name prefix is not a class prefix: the sentence is about the *kind* "
        "of a function's name, and the database is asked -- `name_kind()` "
        "(bytes.hpp:927/933/943) -- whether the name at the function's start is "
        "IDA's own, the prefix being the fallback for a database that cannot be "
        "asked.  That guess was written down twice, seven prefixes in the port "
        "and three here, so on an IDA too old to answer the two modules "
        "disagreed about the same name in both directions: IDA's own "
        "`thunk_140001020` was kept while the port counted it as IDA's, and a "
        "name somebody wrote, `unknown_thing`, was renamed because `unknown_` is "
        "wider than `unknown_libname_`.  One list now "
        "(`ida_compat.AUTO_NAME_PREFIXES`, round 266), entered from both sides by "
        "`test_ui.py` and `test_ida_compat.py`.  No class is guessed from a "
        "prefix anywhere: this row said one was, from the longest prefix a "
        "symbol has, until round 209.",
    ("comments", "pyclassinformer/msvc_rtti.py", "may be this is a bug"):
        "IDA accepts a structure type and does not apply it: the parse waits, "
        "applies the structs again and reports nothing, and row 9.89 is where "
        "a real run says which of the two passes is refused.",
    # round 194 added three words to ADMITS (``might``, ``i think``,
    # ``sometimes``) and these five are what they found
    ("comments", "pyclassinformer/get_func_colors.py", "The version might have a bug"):
        "The comment records a behaviour of IDA 9.3 seen from outside -- "
        "`get_chooser_rows()` with `GCRF_ALL` crashing on some chooser states -- "
        "and the code guards against it rather than reproducing it: an empty "
        "first row means \"do not ask for all rows\".  Whether 9.3 crashes, and "
        "whether row 0 is empty when it does, is not written down anywhere in "
        "the SDK; the guard costs one extra call on a chooser whose first row "
        "is empty and is kept for every version, which is the safe direction.",
    ("comments", "pyclassinformer/method_classifier.py", "sometimes, a function is not form"):
        "A vftable slot can hold an address IDA has no function at -- a pure "
        "virtual placeholder, a jump into the middle of one, a slot the linker "
        "left empty -- so the code asks `ida_funcs.add_func()` and skips the "
        "slot, with a sentence, when that is refused (round 43).  \"Sometimes\" "
        "is the whole claim, and a test builds a slot that is not a function.",
    ("comments", "pyclassinformer/msvc_rtti.py", "Sometimes, mdisp value is not included"):
        "The vftable's COL offset and the base class array's `mdisp` disagree "
        "for single inheritance and for multiple inheritance with one vftable; "
        "``fix_offset()`` states both cases and reads the offset from the array, "
        "which is what a class with virtual bases shows in a real binary.  Row "
        "9.90 is where a real database settles it.",
    ("comments", "pyclassinformer/msvc_rtti.py", "sometimes, a class has two or"):
        "The same disagreement at the other end: a class with two vftables and "
        "virtual inheritance can have one path at two locator offsets, and the "
        "code keeps the path on both vftables rather than dropping the second.  "
        "A synthetic image cannot build that (it needs virtual inheritance *and* "
        "two vftables on one COL), so this sentence is the documentation and "
        "row 9.90 the measurement.",
    ("comments", "pyclassinformer/pyclassinformer.py", "the Functions subview freezes. I think"):
        "A report from using the plugin, not a claim about the SDK: on IDA 9.0 "
        "a tree widget docked straight into the Functions tab froze the tab "
        "behind it, so the load creates the widget floating and docks it "
        "afterwards, each step guarded on its own.  `set_dock_pos()` answers "
        "\"success\" (kernwin.hpp:5493) and the answer is read (round 141); a "
        "version that does not freeze loses one call, a version that does is "
        "not frozen.  Row 9.81 is the load that would see either.",
    ("comments", "pyclassinformer/msvc_rtti.py", "the count above may be *long*:"):
        "The slot count of a vftable whose end the walk could not find may be "
        "long; the count is not hidden -- ``walk_stopped`` and "
        "``structure_check_failed`` travel with the row and say so.",
    ("comments", "pyclassinformer/method_classifier.py", "a name here would be a"):
        "A name is a guess when no class owns the function: a function that "
        "writes the vftables of two classes where neither is a base of the "
        "other is not a constructor of either, so no name is written and the "
        "run counts the ones it left alone (round 233, "
        "`test_ui.py` builds both cases).",
    ("comments", "pyclassinformer/msvc_rtti.py", "vftable ends, so the slots of"):
        "The same admission in its second line: the slots of the next "
        "structure may be in the list, which is what the report says.",
    ("comments", "pyclassinformer/msvc_rtti.py", "XXXXX::xxx (0,-1,0) -> XXXXX::yyy (0,4,4)"):
        "``xxx``/``yyy`` are placeholders in an example of two subobject "
        "offsets, not an admission: XXX matched a name here.",
    ("comments", "pyclassinformer/pci_chooser.py", "window shows, which may be a"):
        "The list may show a subset of the rows after a filter; that is what "
        "the filter does, and the chooser's own size callback answers the "
        "filtered count.",
    ("comments", "pyclassinformer/pci_port.py", "may belong to the next structure."):
        "\"A vftable's slots may belong to the next structure\" is a fact about "
        "a vftable whose end the walk could not find, and the row carries "
        "``walk_stopped`` for it.",
    ("comments", "pyclassinformer/pci_port.py", "slots), but one of its base"):
        "\"One of its base classes may be a sub-class the older name does not "
        "know\" is why the port asks the class name before the slot count; the "
        "two tiers are the answer.",
    ("comments", "pyclassinformer/pci_port.py", "what a name this tool composes"):
        "\"May be made of\" is the set a name this tool composes is allowed to "
        "use (``is_identifier()``), not a doubt about it.",
    ("comments", "pyclassinformer/pci_report.py", "``structure_check_failed`` says that the method lists"):
        "The report says itself that a method list may be too long: the key is "
        "in every row that walked past a vftable's end.",
    ("comments", "pyclassinformer/pci_utils.py", "says which, so the row itself"):
        "The same key, read the other way: the row cannot say its list may be "
        "long without it, so the sentence is the answer and not a doubt.",
})

ACCOUNTED.update({
    # --- the words that travel ------------------------------------------
    ("strings", "pyclassinformer/get_func_colors.py", "'said'"):
        "The key each module's own ``SaidOnce`` holds -- every one of the five "
        "is that module's set, so the word cannot collide across modules, and "
        "the test of the one-line warning is what holds each end.",
    ("strings", "pyclassinformer/mc_tree.py", "'lib'"):
        "``library_state()`` answers it (msvc_rtti.py:778-780) and the summary, "
        "the tree and the report read the same word back; ``test_rtti`` and "
        "``test_report`` hold both ends.",
    ("strings", "pyclassinformer/msvc_rtti.py", "'limit'"):
        "The reason ``walk_stopped()`` records when the slot walk hit "
        "``max_entries``, and the key of the counter ``{\"no_code\": n, "
        "\"limit\": n}`` (msvc_rtti.py:732-742) that ``structure_check_failed`` "
        "is built from.",
    ("strings", "pyclassinformer/msvc_rtti.py", "'user'"):
        "``library_state()`` answers it (msvc_rtti.py:780) and ``ida_compat`` "
        "asks the same word of a name's source (ida_compat.py:551): two "
        "vocabularies that share it, kept apart by which function answers.",
    ("strings", "pyclassinformer/pci_port.py", "'class'"):
        "``class_path_kind()``'s answer for a name path that names a class, "
        "which is what decides the two tiers of a match (pci_port.py:413, "
        ":500, :1692).",
    ("strings", "pyclassinformer/pci_port.py", "'other_signature'"):
        "The verdict of ``_rename_verdict()`` (pci_port.py:2211-2232), the "
        "counter of ``_failed()`` and the key of ``refusal_sentence()``: one "
        "word for one refusal, and the test that counts it holds all three "
        "(round 184: this row named a ``_verdict`` that no module has).",
    ("strings", "pyclassinformer/pci_port.py", "'renamed'"):
        "The verdict, the counter and the label of ``COUNTER_TEXT`` "
        "(pci_port.py:2539) -- ``format_counters()`` prints the label, so the "
        "two are one word by test.",
    ("strings", "pyclassinformer_plugin.py", "'no qt'"):
        "``entries_not_drawn()``'s answer for a session with no Qt "
        "(pyclassinformer_plugin.py:606-613), and the default of "
        "``say_the_entries_were_attached_again()``: the reload of a plugin in "
        "idalib is the case both mean (round 184: this row named a "
        "``menu_state`` that no module has).",
    ("strings", "pyclassinformer_plugin.py", "'read'"):
        "``entries_not_drawn()``'s answer for a menu it could read "
        "(pyclassinformer_plugin.py:600-617), and the key "
        "``pci_config._said_once(\"read\", path)`` uses -- the same word in "
        "two vocabularies, and neither reads the other's set (round 184: "
        "this row named a ``menu_state`` that no module has).",
})

def _reach(reason, pairs):
    return dict.fromkeys([("reach", path, owner) for path, owner in pairs],
                         reason)


#: The answer every unreached definition gets: what calls it, if anything does.
#: The count is §4's to state (round 198: this comment carried a second copy of
#: it, and a walk that grows would leave the comment naming a number that is no
#: longer the walk's).  A callback of IDA is called by name; a protocol method
#: by Python; a seam by a test -- and a name none of those calls would be dead.
ACCOUNTED.update(_reach(
    "The ``chooser_t`` callback of that name: IDA calls it, no line of this "
    "code does (py_kernwin_choose.py:281-418 is the class of them), and the "
    "tests call the same methods to hold the answers they give.",
    [("pyclassinformer/mc_tree.py", "mc_tree_t." + name) for name in
     ("OnInit", "OnGetSize", "OnGetLine", "OnSelectLine", "OnGetEA",
      "OnGetLineAttr", "OnInsertLine", "OnDeleteLine", "OnEditLine",
      "OnSelectionChange", "OnRefresh", "OnGetDirTree")]
    + [("pyclassinformer/pci_chooser.py", "pci_chooser_t." + name) for name in
       ("OnInit", "OnGetSize", "OnGetLine", "OnSelectLine", "OnGetEA",
        "OnGetLineAttr", "OnPopup", "OnClose")]))

ACCOUNTED.update(_reach(
    "A ``dirtree_t`` callback: the tree IDA built calls it by name "
    "(dirtree.hpp:314 is the class), and the table above says what the empty "
    "answer means.",
    [("pyclassinformer/mc_tree.py", "my_dirspec_t." + name) for name in
     ("get_inode", "get_attrs", "unlink_inode")]))

ACCOUNTED.update(_reach(
    "Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), "
    "``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``"
    ") and the garbage collector (the two ``__del__``).",
    [("pyclassinformer/ida_compat.py", "SaidOnce.__contains__"),
     ("pyclassinformer/ida_compat.py", "SaidOnce.__len__"),
     ("pyclassinformer/ida_compat.py", "StructInfo.__repr__"),
     ("pyclassinformer/pci_utils.py", "segment_view.__repr__"),
     ("pyclassinformer_plugin.py", "_entry_watch_t.__call__"),
     ("pyclassinformer/qtutils.py", "enable_toolbar_t.__del__"),
     ("pyclassinformer_plugin.py", "pci_plugmod_t.__del__")]))

ACCOUNTED.update(_reach(
    "``action_handler_t.activate()`` is called by IDA when the action is "
    "invoked (kernwin.hpp:5030), and the context it is handed is the one the "
    "table above says is not read.",
    [("pyclassinformer/pci_chooser.py", "filter_action_t.activate"),
     ("pyclassinformer/pci_chooser.py", "export_action_t.activate"),
     ("pyclassinformer/pci_port.py", "port_action_t.activate"),
     ("pyclassinformer_plugin.py", "pci_plugin_t.exec_pci_action.activate")]))

ACCOUNTED.update({
    ("reach", "pyclassinformer_plugin.py",
     "pci_plugin_t.register_icon.updated_actions"):
        "``ui_updated_actions`` -- ``IDA is done updating actions`` "
        "(kernwin.hpp:876) -- is the hook that sets the icon, and round 165 gave "
        "it the line it says when the icon cannot be set.",
    ("reach", "pyclassinformer/qtutils.py", "enable_toolbar_t.ready_to_run"):
        "``ui_ready_to_run`` -- ``all UI elements have been initialized`` "
        "(kernwin.hpp:666) -- is the moment the toolbar can be shown, which is "
        "the whole reason this hook exists.",
    # --- the seams a test is the only caller of -------------------------
    ("reach", "pyclassinformer/pyclassinformer.py", "parse_rtti"):
        "A documented seam: \"the entry point for scripts that only need the "
        "parsing result\", reached in this tree by `test_ui`.",
    ("reach", "pyclassinformer/pci_port.py", "build_document"):
        "A documented seam: the port file of a result as JSON text, which a "
        "script can write without the dialog; `test_port` is its caller.",
    ("reach", "pyclassinformer/ida_compat.py", "has_module"):
        "The seam a script asks whether an IDAPython module is there, so that it "
        "can take the other path itself; `test_ida_compat` is its caller here.",
    ("reach", "pyclassinformer/ida_compat.py", "get_struct_tid"):
        "The one answer to \"which type id has this structure\", so that two "
        "callers cannot disagree about it; the tests are the caller in this "
        "package.",
    ("reach", "pyclassinformer/msvc_rtti.py", "find_symbol_vftables"):
        "The seam `test_symbols` drives the whole PDB-only path through: a "
        "vftable that only a symbol names has no RTTI to find it by.",
    ("reach", "pyclassinformer/pci_chooser.py", "pci_chooser_t.get_hierarychy"):
        "One of the two helpers that carry their historical spelling so that a "
        "caller written against an older release still works; "
        "`test_backwards_compatible_helpers` covers both.",
    ("reach", "pyclassinformer/pci_chooser.py",
     "pci_chooser_t.get_hierarychy_order"):
        "The second of the two historical spellings, covered by the same test as "
        "the first.",
    ("reach", "pyclassinformer/pci_utils.py", "segment_view.as_tuple"):
        "The tuple a caller unpacks when it wants the four numbers of a segment "
        "without the object; `test_search_area` is its caller.",
    ("reach", "pyclassinformer/pci_utils.py", "utils.get_strlen"):
        "The length of a string without reading it, which is what the report "
        "does; `test_utils` is the caller here.",
    ("reach", "pyclassinformer/pci_utils.py", "utils.is_vtable"):
        "The question \"is this address a vftable\" as one call, for a script "
        "that has an address and not a parse; `test_utils` holds its two "
        "answers.",
    ("reach", "pyclassinformer/qtutils.py", "can_use_qt"):
        "A one line wrapper of ``_import_qt() is not None`` that nothing in the "
        "plugin calls, and this row is the whole of its documentation: it is "
        "kept because deleting it deletes the only check that a session without "
        "Qt answers ``False``.",
    ("reach", "pyclassinformer/qtutils.py", "get_qver"):
        "The same shape: the Qt version as two numbers, called by nothing in "
        "the plugin, documented nowhere but here, and kept because its two "
        "answers -- ``(0, 0)`` without Qt, the binding's version with it -- are "
        "the only check of the parsing.",
    ("reach", "pyclassinformer/qtutils.py", "get_widget"):
        "The walk up the parent chain that `get_qmain_window()` was cut from; "
        "`test_qtutils` drives it with `max_try=1/2/3`, which is how the bound "
        "of §5 is held.",
    ("reach", "pyclassinformer_plugin.py", "report_menu_entries"):
        "The function a user runs from the console to see where the entries "
        "went: `docs/real-ida-checks.md` row 9.70 tells them to paste it, so it "
        "is a seam and not dead code.",
    ("reach", "pyclassinformer_plugin.py", "repair_menu"):
        "The half of that report a user can act on: it puts back what is not in "
        "the menu, and the row that asks a real IDA to check the answer is 9.70 "
        "as well.",
    ("reach", "pyclassinformer_plugin.py", "PLUGIN_ENTRY"):
        "IDA's entry point, looked up by name when the file is loaded "
        "(py_idaapi.py:466 is the shape of it); `test_port` and `test_ui` call it "
        "to load and unload the plugin.",
})

#: The findings this round removed instead of answering: an argument this code
#: accepted and never read, with the call that passed it.
FIXED = (
    ("pyclassinformer/msvc_rtti.py",
     "rtti_parser.run(icon)", "the icon is used by the chooser and the tree, "
     "which ``run_pci()`` passes it to itself; ``run()`` never read it"),
    ("pyclassinformer/msvc_rtti.py",
     "rtti_parser.prepare(force)", "the context is refreshed on every call; "
     "no caller ever asked for the other behaviour"),
    ("pyclassinformer/pci_report.py",
     "_addr(ea, u)", "the address is formatted the same way for both pointer "
     "widths, and no caller passed ``u``"),
    ("pyclassinformer/lib_classes_checker.py",
     "does_class_match_regex_ptns(name, ptns)", "the patterns are compiled once "
     "in ``__init__()``; the argument was the former per-call API's"),
    ("pyclassinformer/msvc_rtti.py",
     "RTTICompleteObjectLocator.get_refeas()", "a COL's ``refeas`` is read by "
     "two other functions, and both answer the question; no line named this one"),
)


# --------------------------------------------------------------------------
# the document, and the block the tables and the counts are written into
# --------------------------------------------------------------------------
def document(path=None):
    with open(path or DOC, encoding="utf-8") as handle:
        return handle.read()


def without_block(text):
    """The document's own words: the block this script writes is not one."""
    if BEGIN not in text or END not in text:
        return text
    head = text[:text.index(BEGIN)]
    tail = text[text.index(END) + len(END):]
    return head + tail


# --------------------------------------------------------------------------
# the block: the tables and the counts, written by `--update`
# --------------------------------------------------------------------------
TITLES = {
    "bodies": "9.1 The bodies that do nothing",
    "parameters": "9.2 The parameters nobody reads",
    "comments": "9.3 The comments that admit something",
    "literals": "9.4 The literals that bound a run",
    "strings": "9.5 The words that travel between functions",
    "reach": "9.6 The definitions no line of the package reads",
}


def _row(key, line):
    """One table row: the finding, where it is, and the sentence that answers."""
    what = " ".join("``%s``" % part for part in key[2:]) or "``<module>``"
    where = "``%s:%d``" % (key[1].split("/")[-1], line)
    # a finding with no answer is still a row of the table: the table is what
    # a reader sees, and ``check`` is what fails the suite for it
    return "| %s | %s | %s |" % (what, where, ACCOUNTED.get(
        key, "**no answer yet -- `inventory_check.py check` fails for it**"))


def render(root=None):
    """The whole block between the markers: four tables and the counts."""
    found = findings(root)
    out = []
    for kind in KINDS:
        keys = sorted((key for key in found if key[0] == kind),
                      key=lambda key: (key[1], found[key]))
        out.append("### " + TITLES[kind])
        out.append("")
        out.append("| Finding | Where | Why it is the right answer |")
        out.append("| --- | --- | --- |")
        for key in keys:
            out.append(_row(key, found[key]))
        out.append("")
    out.append("```text")
    out.extend(summary(root))
    out.append("```")
    return "\n".join(out)


#: The section of the document whose table counts the tests, and the row of it
#: that does: ``| tests | 1560 | 1565 | ... |`` under ``| Figure | Round 163 |``.
SEVEN = "## 7. What this did to the numbers"
#: "Round 189's twenty-one are six in ..." and "the eleven tests of round 193 and
#: the two of this one are the 1838" are the two shapes the prose states a
#: round's test count in.  The number is a claim about the table above it, and
#: nothing compared the two until round 252: round 189's paragraph said nineteen
#: where the column grew by 21, and round 193's said ten where it grew by 11
#: (twelve tests added, one removed).  Measured at round 188's, 189's, 190's,
#: 192's, 193's and 194's own commits, the suite was 1750, 1771, 1791, 1825,
#: 1836 and 1838: the column was right and the sentence was not.
PROSE_ROUND = re.compile(r"Round (\d+)'s ([A-Za-z0-9-]+)")
PROSE_TESTS_OF = re.compile(r"the ([A-Za-z0-9-]+) tests of round (\d+)")
#: the numbers the prose spells, up to the most a round has added
SPELLED = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
    "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20,
    "thirty": 30, "forty": 40,
}
#: how many rounds the prose must state in a shape this check reads, so that a
#: round that rewords the sentence says so instead of leaving silently
FEWEST_CLAIMS = 8


#: §11 names three functions whose body is written in two modules -- `OnGetEA`,
#: `_count` and `update` -- and says the walk above (§11's heredoc) is what finds
#: the next one.  The walk had never been run by anything since round 194: a
#: fourth duplicate would have been a paragraph nobody re-ran.  It is a function
#: now, and the three names are held here (round 253).
DUPLICATES_NAMED = ("OnGetEA", "_count", "update")


def duplicate_bodies(root=None):
    """``{name: [module, ...]}`` -- the same body written in two modules (§11).

    The body is the syntax tree, with the docstring dropped: two functions that
    say the same thing in different words are two functions, and two that are the
    same function are one promise written twice.
    """
    found = {}
    for path in sources(root or REPO):
        module = relative(root or REPO, path)
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            body = node.body
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)):
                body = body[1:]
            digest = hashlib.sha1("".join(ast.dump(item) for item in body)
                                  .encode("utf-8")).hexdigest()
            found.setdefault((node.name, digest), []).append(module)
    same = {}
    for (name, _digest), modules in found.items():
        if len(set(modules)) > 1:
            same.setdefault(name, [])
            for module in modules:
                if module not in same[name]:
                    same[name].append(module)
    return {name: sorted(modules) for name, modules in same.items()}


def check_duplicates(root=None, verbose=False):
    """Are the duplicates §11 names still the three it names?  0 or 1."""
    same = duplicate_bodies(root)
    named, found = set(DUPLICATES_NAMED), set(same)
    problems = []
    for name in sorted(found - named):
        problems.append("  ? %s is written in %d modules and §11 does not name it "
                        "(%s)" % (name, len(same[name]), ", ".join(same[name])))
    for name in sorted(named - found):
        problems.append("  ? §11 names {} and the walk no longer finds it -- "
                        "the paragraph and the code have parted".format(name))
    for line in problems:
        print(line)
    print("duplicates: %d names are the same body in two modules, %d of them the "
          "ones §11 names" % (len(same), len(found & named)))
    if verbose:
        for name in sorted(same):
            print("      %s: %s" % (name, ", ".join(same[name])))
    return 1 if problems else 0


def spelled_number(word):
    """``nineteen``, ``twenty-one``, ``34`` -- a number as a sentence writes it."""
    word = word.strip().lower()
    if word.isdigit():
        return int(word)
    if word in SPELLED:
        return SPELLED[word]
    tens, _, ones = word.partition("-")
    if tens in SPELLED and ones in SPELLED:
        return SPELLED[tens] + SPELLED[ones]
    return None


def tests_by_round(text):
    """``{round: tests}``: the tests row of §7, under its own header."""
    if SEVEN not in text:
        return {}
    section = text[text.index(SEVEN):].split("\n## ")[0]
    table = [line for line in section.split("\n") if line.startswith("| ")]
    if not table:
        return {}
    header = [cell.strip() for cell in table[0].strip().strip("|").split("|")]
    row = [line for line in table if line.startswith("| tests |")]
    if not row:
        return {}
    values = [cell.strip() for cell in row[0].strip().strip("|").split("|")][1:]
    counts = {}
    for name, value in zip(header[1:], values):
        match = re.fullmatch(r"Round (\d+)", name)
        if match and value.isdigit():
            counts[int(match.group(1))] = int(value)
    return counts


def round_claims(text):
    """``[(round, the tests it says it added, the phrase)]`` -- §7's prose.

    Only that section is read: the sentences of §8 and later describe the rule
    and quote a round's count as an example, and an example is not a claim about
    the table.
    """
    if SEVEN in text:
        text = text[text.index(SEVEN):].split("\n## ")[0]
    claims = []
    for match in PROSE_ROUND.finditer(text):
        number = spelled_number(match.group(2))
        if number is not None:
            claims.append((int(match.group(1)), number, match.group(0)))
    for match in PROSE_TESTS_OF.finditer(text):
        number = spelled_number(match.group(1))
        if number is not None:
            claims.append((int(match.group(2)), number, match.group(0)))
    return claims


def check_round_claims(root=None, verbose=False):
    """Does each round's paragraph state the growth §7's column measured? 0 or 1."""
    text = document(os.path.join(root or REPO, "docs", "inventory.md"))
    counts = tests_by_round(text)
    if not counts:
        #: a document without §7's table has no column for a sentence to agree
        #: with; the table itself is what the other tests of the file read
        return 0
    compared, wrong = 0, []
    for number, claimed, phrase in round_claims(text):
        if number not in counts or (number - 1) not in counts:
            continue
        compared += 1
        grew = counts[number] - counts[number - 1]
        if grew != claimed:
            wrong.append((number, claimed, grew, phrase))
    for number, claimed, grew, phrase in wrong:
        print("  ? round {}'s paragraph says {} tests, §7's column grew by {} "
              "({})".format(number, claimed, grew, phrase))
    print("prose: {} round{} state how many tests they added, {} with the "
          "number the column grew by".format(compared, "" if compared == 1 else "s",
                                             compared - len(wrong)))
    if compared < FEWEST_CLAIMS:
        print("  ! the prose states {} round's test counts and this check "
              "reads the sentence: a paragraph that words it differently is a "
              "round nothing compares".format(compared))
        return 1
    if wrong and verbose:
        print("      the table: {}".format(
            ", ".join("round {} {}".format(n, counts[n]) for n, _c, _g, _p in wrong)))
    return 1 if wrong else 0


# --------------------------------------------------------------------------
# the lines the four lists cite
# --------------------------------------------------------------------------
#: The four lists are §1 (what has no implementation), §5 (the hard-coded
#: numbers), §6 (the doubts) and the tables of §13; three of them cite a line of
#: this repository in nearly every row -- "`mc_tree.MAX_FOLDER_NAME` (`:85`)", or a
#: backticked line number with no file name at all -- and round 255 found what
#: that costs: the citations were written for the code as it stood and the code
#: moved under them (a module split in two put `pci_utils.get_vtbl_methods()` at
#: :279 while the row still said :267), and nothing read them.  `tests/test_docs.py` reads the citations that **name their
#: file** -- the file exists, the line exists, the line is not blank -- and skips
#: the 133 that do not, which is most of these.
#:
#: The three columns of the walk below are the three things a citation promises:
#: the file is a file of this repository, the line is a line of it, and the line
#: is the one the row is talking about -- the definition of the name the row
#: names, the assignment of the constant, and, in §5, a line that holds the
#: literal the row is a row about.  A citation whose line has drifted is worse
#: than no citation at all, which is the sentence round 192 wrote.
LISTED = (("§1", "## 1. ", "## 2. ", (0, 1, 2)),
          ("§5", "## 5. ", "## 6. ", (0, 1, 2, 3, 4)),
          ("§6", "## 6. ", "## 7. ", (0, 1, 2)))

#: the column of each list that names the *site* the row is about: §5's number is
#: a claim about that column, and the other columns cite where its effect shows
SITE = {"§5": 1}

#: ``file.py:12``, ``file.py:12-20``, ``:12`` and ``:12-20``: the four shapes a
#: row of the three lists writes a citation in
CITATION = re.compile(r"`(?:(?P<file>[A-Za-z_][A-Za-z0-9_]*\.(?:py|hpp|h|i|brief)))?:"
                      r"(?P<first>\d+)(?:-(?P<last>\d+))?`")

#: a file named before the citation that belongs to it: ``pci_utils.py``,
#: ``kernwin.hpp``, ``typeinf.i``.  The extension is what makes it a file; a bare
#: ``WATCH_LOOKS`` in the same row is a constant of the code, not a source
NAMED_FILE = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*\.(?:py|hpp|h|i|brief))")

#: a module of this repository named by one of its names: ``pci_utils.``
DOTTED = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*)\.[A-Za-z_]")

#: a backticked name followed by at most the parentheses of its call -- the shape
#: where the row promises *which* definition the line is:
#: ``mc_tree.MAX_FOLDER_NAME``, ``get_strlit(max_len=8192)``
TIGHT = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
                   r"\s*(?:\([^`]*\))?`")

#: the same, on the other side: a row that writes the line first and the name
#: after it -- ``:1939`` (`parse()`) -- which §5 does whenever one row names
#: several functions of one module
AFTER = re.compile(r"^[^`]{0,3}`([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
                   r"\s*(?:\([^`]*\))?`")

_DEFINITIONS = {}


def _source_of(root, name):
    """The file a citation names, or ``None`` when this repository has none.

    ``None`` is the answer for the SDK's headers and for IDAPython's own examples
    -- ``kernwin.hpp``, ``choose.py`` -- which are not files of this repository
    and whose citations `tools/sdk_check.py` reads.
    """
    for folder in ("pyclassinformer", "tools", "tests", "", "."):
        path = os.path.join(root or REPO, folder, name)
        if os.path.isfile(path):
            return path
    return None


def _definitions(root, name):
    """``(lines, {name: [span]}, {NAME: [assignment line]})`` of a module."""
    key = (root, name)
    if key not in _DEFINITIONS:
        with open(_source_of(root, name), encoding="utf-8") as handle:
            source = handle.read()
        tree = ast.parse(source)
        spans, assigned = {}, {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                first = min([node.lineno] + [d.lineno for d in node.decorator_list])
                last = max(getattr(inner, "lineno", first) for inner in ast.walk(node))
                spans.setdefault(node.name, []).append((first, last))
        #: every assignment, not only the module's: §1 cites ``has_rtti = False``
        #: in a class body and §5 cites constants of a class, and a citation of a
        #: name is a citation of the line that gives it its value wherever that is
        for node in ast.walk(tree):
            targets = node.targets if isinstance(node, ast.Assign) else (
                [node.target] if isinstance(node, ast.AnnAssign) else [])
            for target in targets:
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, []).append(node.lineno)
                elif isinstance(target, ast.Attribute):
                    assigned.setdefault(target.attr, []).append(node.lineno)
        _DEFINITIONS[key] = (source.splitlines(), spans, assigned)
    return _DEFINITIONS[key]


def _rows(text, title, following):
    """The data rows of one of the lists, as lists of cells."""
    if title not in text:
        return []
    start = text.index(title) + len(title)
    tail = text[start:]
    if following in tail:
        end = start + tail.index(following)
    elif "\n## " in tail:
        #: a stand-in document may hold the one section a test is about
        end = start + tail.index("\n## ")
    else:
        end = len(text)
    section = text[start:end]
    #: the header row is a row of the table and not a row of the list: ``| Site |``
    #: is the column's name, and counting it made every list one longer
    return [[cell.strip() for cell in line.strip().strip("|").split("|")]
            for line in section.split("\n")
            if line.startswith("| ") and not line.startswith("| ---")
            and line.strip().strip("|").split("|")[0].strip()
            not in ("Site", "Literal", "Doubt")]


#: a row whose whole first cell is one number: ``| `240` | ...``.  §5 is the
#: list of those numbers, so the line it cites has to hold the number too
ONE_NUMBER = re.compile(r"`(0x[0-9a-fA-F]+|\d+)`")


def _spellings(literal):
    """The decimal and hexadecimal spellings of one number."""
    out = {literal}
    if re.fullmatch(r"0x[0-9a-fA-F]+", literal):
        out.add(str(int(literal, 16)))
    if literal.isdigit():
        out.add(hex(int(literal)))
    return out


def listed_citations(root=None):
    """``[(section, file, first, last, name, literal)]`` -- one per citation.

    ``name`` is the name the row writes immediately before the citation, or
    ``None`` when the citation stands on its own -- in which case there is no
    promise about *which* line it is, only that the line is there.  ``file`` can
    be a file this repository does not have (``kernwin.hpp``, IDAPython's own
    ``choose.py``), which is `tools/sdk_check.py`'s reading and not this walk's.
    ``literal`` is §5's number when the row's first cell is one, so the line can
    be asked whether it still holds it.
    """
    text = document(os.path.join(root or REPO, "docs", "inventory.md"))
    found = []
    for tag, title, following, columns in LISTED:
        for cells in _rows(text, title, following):
            source = None
            number = ONE_NUMBER.fullmatch(cells[0]) if cells else None
            literal = number.group(1) if number else None
            for index, cell in enumerate(cells):
                for match in CITATION.finditer(cell):
                    before = cell[:match.start()]
                    files = [name for name in NAMED_FILE.findall(before)]
                    if files:
                        source = files[-1]
                    elif match.group("file"):
                        #: ``(`msvc_rtti.py:1705-1740`)`` -- the file is inside the
                        #: citation, and the next row's `:1669` belongs to it too
                        source = match.group("file")
                    else:
                        dotted = [name for name in DOTTED.findall(before)
                                  if _source_of(root, name + ".py")]
                        if dotted:
                            source = dotted[-1] + ".py"
                    if index in columns:
                        #: the name the row promises this line is: on either side
                        #: of the citation, whichever is closer to it
                        tight = TIGHT.search(before)
                        after = AFTER.search(cell[match.end():])
                        name = None
                        if tight and len(before) - tight.end() <= 2:
                            #: ``name`` then `` (`:N`)``: the name is the subject
                            name = tight.group(1)
                        elif after:
                            #: ``:N`` (`name()`) -- the line first, the name after
                            name = after.group(1)
                        elif tight and len(before) - tight.end() <= 20:
                            #: ``name()`` with a few words between it and its line
                            name = tight.group(1)
                        found.append((tag, match.group("file") or source,
                                      int(match.group("first")),
                                      int(match.group("last")) if match.group("last")
                                      else None,
                                      name,
                                      literal if index == SITE.get(tag) else None))
    return found


def check_citations(root=None, verbose=False):
    """Do the lines the four lists cite hold what their rows say?  0 or 1.

    The rule is four questions per citation: is the file one of this
    repository's (a citation of ``kernwin.hpp`` or of IDAPython's own example is
    `tools/sdk_check.py`'s question, not this one), is the line a line of it, is
    the line the one the row is talking about -- when the row writes a name
    immediately before the citation, inside that name's definition or on the
    line that assigns that constant -- and, in §5, does the line still hold the
    number the row is a row about.

    Round 255 wrote it because the answer was no: four rows of §5 still pointed
    at the line the code had been on before a module grew (``get_strlit()`` was
    cited at :484 and defined at :518) and one cited the *use* of a constant
    instead of its definition.
    """
    found = listed_citations(root)
    if not found:
        #: a document without §1/§5/§6 is a stand-in, not one this check can
        #: accuse of anything
        return 0
    problems, outside, read = [], 0, 0
    for tag, file, first, last, name, literal in found:
        if file is None:
            problems.append("%s cites :%d and names no file before it" % (tag, first))
            continue
        if _source_of(root, file) is None:
            outside += 1                     # the SDK's, or another tree's
            continue
        body, spans, assigned = _definitions(root, file)
        read += 1
        if first > len(body):
            problems.append("%s writes %s:%d, and the file has %d lines"
                            % (tag, file, first, len(body)))
            continue
        end = min(last or first, len(body))
        if not any(body[number - 1].strip() for number in range(first, end + 1)):
            problems.append("%s writes %s:%d, which is blank" % (tag, file, first))
            continue
        complaint = None
        if name:
            leaf = name.split(".")[-1]
            if leaf in spans:
                #: a name can be defined more than once (two classes with a
                #: method of that name), so the span the row means is the one
                #: nearest the line it cites
                nearest = min(spans[leaf], key=lambda span: min(
                    abs(span[0] - first), abs(span[1] - first)))
                if last:
                    #: a range promises the definition inside it, and that it
                    #: does not run past the end of that definition
                    inside = any(a <= first and last <= b for a, b in spans[leaf])
                    starts = any(first <= a <= last for a, _b in spans[leaf])
                    if not (inside or starts):
                        complaint = ("%s writes %s() at %s:%d-%d, and it is at %d-%d"
                                     % (tag, leaf, file, first, last,
                                        nearest[0], nearest[1]))
                elif not any(a <= first <= b for a, b in spans[leaf]):
                    complaint = ("%s writes %s() at %s:%d, and it is at %d-%d"
                                 % (tag, leaf, file, first,
                                    nearest[0], nearest[1]))
            elif leaf in assigned:
                if first not in assigned[leaf]:
                    complaint = ("%s writes %s at %s:%d, and it is assigned at %s"
                                 % (tag, leaf, file, first,
                                    ", ".join(str(line) for line in assigned[leaf])))
        if complaint is None and literal and name and leaf in assigned \
                and leaf.isupper():
            #: §5's number is the value of the constant the row names, so the
            #: line that gives the constant its value has to hold the number
            cited = "\n".join(body[first - 1:end])
            if not any(spelling in cited for spelling in _spellings(literal)):
                complaint = ("%s's row about %s cites %s:%d, and the number is not "
                             "on that line" % (tag, literal, file, first))
        if complaint:
            problems.append(complaint)
    for problem in problems:
        print("  ? " + problem)
    print("citations: %d lines cited by the four lists, %d of them this "
          "repository's (%d the SDK's), %d that do not hold what the row says"
          % (len(found), read, outside, len(problems)))
    return 0 if not problems else 1


#: §13's arithmetic: the three checks of ``tools/sdk_check.py`` add up to the
#: total the section states.  The three are that file's to print -- they need the
#: SDK -- and the sum is this file's to read back
UNKNOWNS = re.compile(r"\*\*(\d+) \+ (\d+) \+ (\d+) = (\d+)\*\*")


def four_lists(root=None, verbose=False):
    """What is not known yet, as four lines -- the three this file walks and the
    one it can only count the arithmetic of.

    The question "what is not known yet" is answered by four lists (§1, §5, §6
    and §13 of ``docs/inventory.md``), and round 209 wrote them down together
    because a list nobody reads as a list is a list that grows in silence.
    Reading them one at a time is four commands and three documents; this is the
    one command, and its numbers are the rows and the citations, not a copy of
    them (round 255).
    """
    text = document(os.path.join(root or REPO, "docs", "inventory.md"))
    found = listed_citations(root)
    bodies = len([key for key in findings(root) if key[0] == "bodies"])
    lines = []
    for tag, title, following, _columns in LISTED:
        rows = _rows(text, title, following)
        cited = [entry for entry in found if entry[0] == tag]
        if tag == "§6":
            import rows_check
            open_doubts = len(rows_check.probes(root or REPO))
            lines.append("%s doubtful: %d rows, %d of them open with a probe in "
                         "tools/ida_probe.py, %d settled with the sentence gone"
                         % (tag, len(rows), open_doubts, len(rows) - open_doubts))
        elif tag == "§1":
            lines.append("%s not implemented: %d rows, %d sites cited and all of "
                         "them on the line that holds the site, %d bodies that do "
                         "nothing (§9.1)" % (tag, len(rows), len(cited), bodies))
        else:
            numbers = len([row for row in rows
                           if row and ONE_NUMBER.fullmatch(row[0])])
            lines.append("%s hard-coded: %d rows, %d of them a single number, %d "
                         "lines cited" % (tag, len(rows), numbers, len(cited)))
    match = UNKNOWNS.search(text)
    if match:
        parts = [int(number) for number in match.groups()]
        lines.append("§13 unknown: %d names -- %d callables, %d surface names, %d "
                     "constants, and the three add up (%s)"
                     % (parts[3], parts[0], parts[1], parts[2],
                        "yes" if sum(parts[:3]) == parts[3] else "**no**"))
    else:
        lines.append("§13 unknown: the sentence with its arithmetic is not in the "
                     "document, so this line has nothing to read")
    lines.append("citations: %d lines cited by the three lists, %d of them this "
                 "repository's, %d the SDK's"
                 % (len(found),
                    len([entry for entry in found
                         if entry[1] and _source_of(root, entry[1])]),
                    len([entry for entry in found
                         if entry[1] and not _source_of(root, entry[1])])))
    return lines


def check(root=None, verbose=False, duplicates=True):
    """Every finding accounted for, every reason a sentence.  0 or 1.

    ``duplicates=False`` skips §11's walk: a throwaway tree has none of the three
    names the section holds, and asking it whether it still has them would be
    asking the wrong tree.
    """
    found = findings(root)
    unaccounted = sorted(set(found) - set(ACCOUNTED))
    stale = sorted(set(ACCOUNTED) - set(found))
    words = without_block(document(os.path.join(root or REPO, "docs",
                                                "inventory.md")))
    thin = sorted(key for key, reason in ACCOUNTED.items()
                  if len(reason) < 40 or not reason.endswith("."))
    removed = [_call for _site, _call, _why in FIXED if _call not in words]
    for key in unaccounted + stale + thin:
        print("  ? %s %s -- %s" % (key[1], " ".join(key[2:]),
                                   "not on the list" if key in unaccounted
                                   else "stale" if key in stale
                                   else "its reason is not a sentence"))
    for call in removed:
        print("  ? %s -- removed this round and not in the document" % call)
    print("inventory: %d findings, %d accounted, %d unaccounted, %d stale, "
          "%d without a sentence, %d removals not stated"
          % (len(found), len(ACCOUNTED), len(unaccounted), len(stale),
             len(thin), len(removed)))
    # The prose after §7 says what each round added, and the table above it
    # measured it: the two disagreed twice and nothing read the sentence.
    prose = check_round_claims(root, verbose)
    twice = check_duplicates(root, verbose) if duplicates else 0
    # The three lists cite the lines they are about, and round 255 found that
    # nothing read them: four of §5's rows still pointed at where the code used
    # to be.
    cited = check_citations(root, verbose)
    return 0 if not (unaccounted or stale or thin or removed) and not prose \
        and not twice and not cited else 1


def summary(root=None):
    """The block's four lines: one per walk."""
    found = findings(root)
    lines = []
    for kind in KINDS:
        keys = [key for key in found if key[0] == kind]
        lines.append("%s: %d findings, %d on the list, %d unaccounted"
                     % (kind, len(keys), len([k for k in keys if k in ACCOUNTED]),
                        len([k for k in keys if k not in ACCOUNTED])))
    return lines


def counts(root=None, update=False):
    """Compare the block with the walk; ``--update`` writes it."""
    doc_path = os.path.join(root or REPO, "docs", "inventory.md")
    text = document(doc_path)
    want = render(root).strip()
    if BEGIN not in text or END not in text:
        print("counts: the document has no `inventory_check` block")
        return 1
    have = text[text.index(BEGIN) + len(BEGIN):text.index(END)].strip()
    if have == want:
        for line in summary(root):
            print(line)
        print("counts: the block in docs/inventory.md is the walk")
        return 0
    if update:
        text = (text[:text.index(BEGIN) + len(BEGIN)] + "\n\n" + want + "\n\n"
                + text[text.index(END):])
        with open(doc_path, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("counts: rewrote the block of docs/inventory.md")
        return 0
    for line in summary(root):
        print(line)
    print("counts: the block in docs/inventory.md is stale -- run --update")
    return 1


def branch_rows(root, coverage):
    """``[(path, lines not run, half-taken, arcs onto a line not run)]``.

    §10 of the document was a table a person measured in round 193 and a number
    ("145") in prose, and by round 196 the tree had moved under it -- 142
    branches and three modules with a different count -- with nothing to say so.
    The measurement is a command now: coverage's JSON has ``missing_lines``,
    ``missing_branches`` and ``executed_lines`` per file, and the three columns
    are those three sets read against each other.

    The third column is the one the table was really about: an arc that *lands*
    on a line no run executed is a body nothing has entered, while an arc that
    lands on a line some other path did execute is a condition that only ever
    went one way.  Both are in the table, and the document says which is which.
    """
    with open(coverage, encoding="utf-8") as handle:
        data = json.load(handle)
    measured = {}
    for name, entry in (data.get("files") or {}).items():
        measured[os.path.basename(name)] = entry
    rows = []
    for path in sources(root or REPO):
        entry = measured.get(os.path.basename(path))
        if entry is None:               # not measured: not this command's business
            continue
        executed = set(entry.get("executed_lines") or ())
        missed = set(entry.get("missing_lines") or ())
        arcs = entry.get("missing_branches") or ()
        dead = sum(1 for _from, to in arcs if to > 0 and to not in executed)
        rows.append((relative(root, path), len(missed), len(arcs), dead))
    return rows


def render_branches(root, coverage):
    """The table of §10, as markdown, from one coverage JSON."""
    rows = branch_rows(root, coverage)
    out = ["| Module | Lines no run executes | Half-taken branches | Of them, "
           "landing on a line no run executes |",
           "| --- | --- | --- | --- |"]
    for path, missed, arcs, dead in rows:
        out.append("| `{}` | {} | {} | {} |".format(os.path.basename(path),
                                                   missed, arcs, dead))
    out.append("| **total** | **{}** | **{}** | **{}** |".format(
        sum(row[1] for row in rows), sum(row[2] for row in rows),
        sum(row[3] for row in rows)))
    return "\n".join(out)


#: The five things that take the other side of a branch, and none of them is a
#: behaviour the package promises.  Round 265 measured the 51 branches of §10
#: that no run of the suite had taken and found that the section's own account
#: of them -- "the answer to something that went wrong" or "the input the corpus
#: does not contain" -- did not cover the list: six of the 51 fell to a test the
#: same round wrote (a row with no colour, a widget that is not a menu, a
#: ``render()`` of an empty result ...), and the 34 that are left are a
#: ``database`` (a file whose shape the corpus does not have), a ``guard`` (a
#: line above it makes it impossible), a ``call`` (an argument no line of the
#: package passes), an ``ida`` (a version or a session the mock is not), and --
#: no longer one at all -- a ``refusal``: every one of those had already fallen
#: to a double that refuses.
BRANCH_KINDS = ("database", "guard", "call", "ida", "refusal")

#: One sentence per half-taken branch: what would take the other side, and what
#: it would say.  Keyed by ``(module, the line, the line the arc goes to)``, so
#: a branch that moves is a branch that has to be read again -- the table cannot
#: outlive the code it describes.  Every arc the run did not take needs an
#: entry and every entry needs an arc, both ways, or the command fails.
#:
#: What a row is *not*: a promise that the other side cannot happen.  Twenty-one
#: of the 34 say ``database``, and most of those are a fixture a later round
#: could build -- the table is that work, written down, instead of a paragraph
#: saying "the rest look like the four sites named above".
BRANCH_ANSWERS = {
    ("pyclassinformer/ida_compat.py", 723, 728): (
        "guard", "`registered` cannot be False here: the call at `:688` and the "
        "retry at `:710` are the only two places that set it, and `:713` "
        "returns for a False either of them leaves."),
    ("pyclassinformer/mc_tree.py", 309, 311): (
        "database", "A vftable whose IDA name is auto-generated and whose RTTI "
        "pointer the database does not have: every fixture either names the "
        "vftable or builds the locator beside it (`:308`)."),
    ("pyclassinformer/msvc_rtti.py", 659, 657): (
        "guard", "`symbol_vftables_skipped()` writes one of two reasons and no "
        "third (`:2397`, `:2405`), so the loop cannot meet one it does not "
        "count; the `or \"no reason recorded\"` at `:667` is for a reason a "
        "later round adds."),
    ("pyclassinformer/msvc_rtti.py", 747, 743): (
        "guard", "`truncated_slots` is written with `no_code` or `limit` and no "
        "other word (`pci_utils.py:333-337`)."),
    ("pyclassinformer/msvc_rtti.py", 1072, 1075): (
        "database", "A type descriptor shorter than four bytes: "
        "`fallback_type_name()` answers nothing for a name too short to strip "
        "(§9.4) and the shortest real mangled name is longer than that."),
    ("pyclassinformer/msvc_rtti.py", 1316, 1319): (
        "call", "`reported=None` is the default for a caller outside the parse: "
        "the parse passes the run's set (`:1975`)."),
    ("pyclassinformer/msvc_rtti.py", 1338, 1343): (
        "database", "A base class descriptor with no class hierarchy descriptor "
        "pointer; every BCD the fixtures build has one."),
    ("pyclassinformer/msvc_rtti.py", 1405, 1412): (
        "database", "A path the walk refuses because it was already added: "
        "virtual inheritance with two paths to one locator offset."),
    ("pyclassinformer/msvc_rtti.py", 1415, 1425): (
        "database", "The unwind loop with nothing to pop: a base class array "
        "whose `nb_cbs` counts disagree, which is a damaged array."),
    ("pyclassinformer/msvc_rtti.py", 2003, 2005): (
        "database", "A locator with no type descriptor (`col.td is None`): the "
        "parse drops such a candidate."),
    ("pyclassinformer/msvc_rtti.py", 2005, 2001): (
        "database", "A locator with no hierarchy descriptor, for the same "
        "reason."),
    ("pyclassinformer/msvc_rtti.py", 2012, 2014): (
        "database", "A base class descriptor with no CHD pointer."),
    ("pyclassinformer/msvc_rtti.py", 2014, 2010): (
        "database", "A base class descriptor whose type descriptor was "
        "rejected: the parse drops it, so it never reaches the eas table."),
    ("pyclassinformer/pci_annotate.py", 362, -337): (
        "database", "A locator whose type descriptor pointer is `BADADDR`: the "
        "parse reports no such candidate."),
    ("pyclassinformer/pci_annotate.py", 389, 407): (
        "database", "A hierarchy descriptor that is there and whose address is "
        "`BADADDR`."),
    ("pyclassinformer/pci_annotate.py", 397, 399): (
        "database", "A hierarchy descriptor without a base class array, in one "
        "the parser accepted."),
    ("pyclassinformer/pci_annotate.py", 518, 510): (
        "database", "Two slots of one vftable that hold one function -- the "
        "shape `tests/test_port.py`'s `share_a_slot` builds for the port, which "
        "no annotation test builds."),
    ("pyclassinformer/pci_annotate.py", 523, 520): (
        "database", "The same referring function twice in one `refeas`."),
    ("pyclassinformer/pci_chooser.py", 236, 235): (
        "guard", "`POPUP_PORT_ORDER` and `PORT_ACTIONS` hold the same three "
        "entries, and since round 265 a test says so; a drift fails the suite "
        "before the menu can lose an entry."),
    ("pyclassinformer/pci_config_form.py", 107, 101): (
        "guard", "`opened_with` is filled at `:64` before the only caller of "
        "this method (`OnFormChange`) can reach it."),
    ("pyclassinformer/pci_port.py", 874, 873): (
        "database", "A type system whose base list holds an empty or a repeated "
        "name (`type_bases`)."),
    ("pyclassinformer/pci_port.py", 1161, 1159): (
        "database", "A port file whose hierarchy entry has no class name -- a "
        "damaged file, which `document_problem()` refuses before this walk "
        "reads it."),
    ("pyclassinformer/pci_port.py", 1163, 1156): (
        "database", "A path whose every entry has no class name."),
    ("pyclassinformer/pci_port.py", 1686, 1695): (
        "database", "A vftable whose mangled name is empty or is its own class "
        "name: a vftable only a symbol names has no type descriptor name."),
    ("pyclassinformer/pci_port.py", 1806, 1808): (
        "call", "`plan(document, result, u=None)`: every caller in the package "
        "passes the run's `utils`."),
    ("pyclassinformer/pci_port.py", 1957, 1959): (
        "database", "A port file whose every match came through the mangled "
        "name or a base class; each fixture matches at least one by class "
        "name."),
    ("pyclassinformer/pci_port.py", 2398, 2406): (
        "database", "Two names refused for the same reason in one run: the "
        "sentence is said once per reason."),
    ("pyclassinformer/pci_utils.py", 453, 451): (
        "database", "A database whose first segment is not the code one: every "
        "fixture starts with `.text`."),
    ("pyclassinformer/pci_utils.py", 487, 489): (
        "call", "`valid_ptr(ea, rl)`: no line of the package passes `rl`."),
    ("pyclassinformer/pci_utils.py", 680, 671): (
        "database", "A vftable among `vftables` that shares neither descriptor "
        "with this one, in the path that has no descriptors at all."),
    ("pyclassinformer/pci_utils.py", 693, 691): (
        "database", "An address two xref lists share that no locator of the "
        "result sits at."),
    ("pyclassinformer_plugin.py", 235, 239): (
        "ida", "A session where `create_menu()` recorded no answer: the name is "
        "written at `:828` only when the menu was made."),
    ("pyclassinformer_plugin.py", 641, 659): (
        "ida", "A session whose repair shrinks the missing list on every pass "
        "and never empties it: the loop then ends on its count and not on its "
        "break."),
    ("pyclassinformer_plugin.py", 1035, 1037): (
        "ida", "An IDA 7.4 -- no `PLUGIN_MULTI` -- whose `init()` runs: the "
        "suite reloads the module without the flag in one test and does not "
        "load it there."),
}

def half_taken_branches(root, coverage):
    """``[(module, from, to, the line)]``: every arc the run did not take."""
    with open(coverage, encoding="utf-8") as handle:
        data = json.load(handle)
    measured = {}
    for name, entry in (data.get("files") or {}).items():
        measured[os.path.basename(name)] = entry
    rows = []
    for path in sources(root or REPO):
        entry = measured.get(os.path.basename(path))
        if entry is None:               # not measured: not this command's business
            continue
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().split("\n")
        for _from, to in entry.get("missing_branches") or ():
            text = lines[_from - 1].strip() if 0 < _from <= len(lines) else ""
            rows.append((relative(root, path), _from, to, text))
    return sorted(rows)


def unused_branch_answers(rows):
    """Entries of :data:`BRANCH_ANSWERS` that no arc of ``rows`` needs."""
    found = {(module, start, end) for module, start, end, _text in rows}
    return sorted(key for key in BRANCH_ANSWERS if key not in found)


def branches_without_an_answer(rows):
    """Arcs of ``rows`` that :data:`BRANCH_ANSWERS` does not name."""
    return [(module, start, end) for module, start, end, _text in rows
            if (module, start, end) not in BRANCH_ANSWERS]


def render_branch_answers(root, coverage):
    """§10's second table: one row per half-taken branch, with what would take it."""
    rows = half_taken_branches(root, coverage)
    out = ["| Where | The line | The way not taken | Kind | What would take it |",
           "| --- | --- | --- | --- | --- |"]
    for module, start, end, text in rows:
        kind, why = BRANCH_ANSWERS.get((module, start, end), ("?", ""))
        way = ("the end of the function" if end < 0
               else "the arc to `:{}`".format(end))
        out.append("| `{}:{}` | `{}` | {} | {} | {} |".format(
            module, start, _escape(text), way, kind, why))
    counts = {kind: sum(1 for row in rows
                        if BRANCH_ANSWERS.get((row[0], row[1], row[2]),
                                              ("?",))[0] == kind)
              for kind in ("database", "guard", "call", "ida", "refusal")}
    out.append("| **{}** | | | {}".format(
        len(rows), ", ".join("{} {}".format(count, kind)
                             for kind, count in counts.items() if count)) + " | |")
    return "\n".join(out)


def _escape(text):
    """A markdown table cell cannot hold a pipe."""
    return text.replace("|", "\\|")


def branches(root=None, coverage=None, update=False):
    """Compare §10's two tables with a coverage run; ``--update`` writes both."""
    if not coverage:
        print("inventory_check.py: error: branches needs --coverage <file>",
              file=sys.stderr)
        return 2
    if not os.path.isfile(coverage):
        print("inventory_check.py: error: {} is not there".format(coverage),
              file=sys.stderr)
        return 2
    doc_path = os.path.join(root or REPO, "docs", "inventory.md")
    text = document(doc_path)
    for begin, end, name in ((BRANCHES_BEGIN, BRANCHES_END, "branches"),
                             (BRANCH_ROWS_BEGIN, BRANCH_ROWS_END, "branch-rows")):
        if begin not in text or end not in text:
            print("branches: the document has no `{}` block".format(name))
            return 1
    rows = half_taken_branches(root, coverage)
    silent = branches_without_an_answer(rows)
    unused = unused_branch_answers(rows)
    for module, start, end in silent:
        print("  {}:{} -> {} -- no kind and no sentence in BRANCH_ANSWERS"
              .format(module, start, end))
    for module, start, end in unused:
        print("  {}:{} -> {} -- BRANCH_ANSWERS has an entry no branch needs"
              .format(module, start, end))
    if silent or unused:
        print("branches: {} half-taken branch(es) with no answer, {} answer(s) "
              "no branch needs".format(len(silent), len(unused)))
        return 1
    wants = [render_branches(root, coverage),
             render_branch_answers(root, coverage)]
    stale = []
    for begin, end, want, what in ((BRANCHES_BEGIN, BRANCHES_END, wants[0], "table"),
                                   (BRANCH_ROWS_BEGIN, BRANCH_ROWS_END,
                                    wants[1], "rows")):
        have = text[text.index(begin) + len(begin):text.index(end)].strip()
        if have != want:
            stale.append((begin, end, want, what))
    if not stale:
        print("branches: the table of docs/inventory.md is this run")
        print("branches: the rows of docs/inventory.md are this run")
        return 0
    if update:
        for begin, end, want, _what in stale:
            text = (text[:text.index(begin) + len(begin)] + "\n\n" + want
                    + "\n\n" + text[text.index(end):])
        with open(doc_path, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("branches: rewrote the block{} of docs/inventory.md".format(
            "s" if len(stale) > 1 else ""))
        return 0
    print("branches: the {} of docs/inventory.md is stale -- run --update".format(
        " and the ".join(sorted(what for _b, _e, _w, what in stale))))
    return 1


#: Why a statement that no run executes is right not to have one.  Keyed by
#: ``(module, function)`` -- the module is a file's stem, the function is the
#: name §12 prints (``?`` for a module-level line).  Every missed line has to
#: find an entry and every entry has to be used, both ways, so the table cannot
#: describe code that is no longer there nor leave a line unexplained (round
#: 220).  Both tables are **empty** now (round 224), and that is the point of
#: them: every statement of the package and of the plugin file is executed by
#: some run of the suite.
#:
#: Each word fell to work rather than to an argument.  ``refusal`` (five lines:
#: "IDA will not answer and the double cannot make it not answer") fell to a
#: double that refuses -- a demangler that answers, a name function that
#: refuses, a ``func_start()`` that raises (round 221).  ``second`` (two lines:
#: "the caller already checked") was code no document can reach and was removed
#: (round 221).  ``input`` (seven lines: "a database the corpus does not
#: contain") fell to a database that can be written -- a type descriptor with no
#: name, a range no longer than a pointer, a path recorded for another vftable
#: (round 222).  ``guard`` (four lines: "a line that runs where a test cannot
#: be") fell to a test standing where IDA stands -- the script file executed
#: with ``__name__ == "__main__"``, the plugin file imported from the folder IDA
#: installs it in, and the two ``run()`` entry points the kernel calls (round
#: 224, ``tests/test_the_two_ways_in.py``).
MISSED_SHAPES = {}

#: what the report prints for each shape
MISSED_SHAPE_TEXT = {}


def missed_shape(path, function):
    """``(shape, why)`` for one missed statement, or ``(None, None)``."""
    key = (os.path.splitext(os.path.basename(path))[0], function)
    return MISSED_SHAPES.get(key, (None, None))


def unexplained_shapes(rows):
    """``[(file, line, function)]`` of the missed lines no shape explains."""
    out = []
    for path, number, function, _statement in rows:
        if missed_shape(path, function)[0] is None:
            out.append((relative(REPO, path) if os.path.isabs(path) else path,
                        number, function))
    return out


def measured_modules(coverage):
    """The module stems a coverage JSON measured."""
    with open(coverage, encoding="utf-8") as handle:
        data = json.load(handle)
    return {os.path.splitext(os.path.basename(name))[0]
            for name in (data.get("files") or {})}


def unused_shapes(rows, modules=None):
    """``[(module, function)]`` of the table's entries no missed line needs.

    Only an entry whose module the run *measured* can be called unused: a
    coverage file of one module (a test's fixture) says nothing about the
    others, and a table entry that file does not look at is not stale.
    """
    used = set()
    for path, _number, function, _statement in rows:
        used.add((os.path.splitext(os.path.basename(path))[0], function))
    return sorted(key for key in MISSED_SHAPES
                  if key not in used and (modules is None or key[0] in modules))


def missed_lines(root, coverage):
    """``[(file, line, function, the statement)]``: what no run executed.

    §7 has counted the missed statements since round 163 (69 of them today) and
    §10's prose argued what *kind* of thing they are, but no list named them.
    A count is not an answer to "which code has no run taken it": the number can
    hold one line that is dead and one that is a test nobody wrote, and the
    document says the same sentence about both.  The syntax tree and the
    coverage JSON name them (round 219), and §12 is that list.
    """
    with open(coverage, encoding="utf-8") as handle:
        data = json.load(handle)
    measured = {}
    for name, entry in (data.get("files") or {}).items():
        measured[os.path.basename(name)] = set(entry.get("missing_lines") or ())
    found = []
    for path in sources(root or REPO):
        base = os.path.basename(path)
        if base not in measured:
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        tree = ast.parse(text, path)
        lines = text.split("\n")
        owners = {}
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for sub in ast.walk(node):
                if isinstance(sub, ast.stmt):
                    # the innermost function wins: the walk is outermost first
                    owners[sub.lineno] = node.name
        for number in sorted(measured[base]):
            statement = lines[number - 1].strip() if number <= len(lines) else ""
            found.append((relative(root, path), number, owners.get(number, "?"),
                          statement))
    return found


def render_missed(root, coverage):
    """The table of §12: every statement no run executed, and why it did not.

    The ``Why`` column is :data:`MISSED_SHAPES`'s word, and a row with no word
    says ``unexplained`` -- which the command refuses (round 220).
    """
    rows = missed_lines(root, coverage)
    out = ["| Line | In | The statement | Why |",
           "| --- | --- | --- | --- |"]
    if not rows:
        #: an empty table is a result, not a mistake: the footer says the count
        #: and the reader above the block says how it got there (round 224)
        out.append("| | | | nothing: every statement runs |")
    for path, number, function, statement in rows:
        cell = statement.replace("|", "\\|")
        if len(cell) > 72:
            cell = cell[:69] + "..."
        shape = missed_shape(path, function)[0] or "unexplained"
        out.append("| `{}:{}` | `{}` | `{}` | {} |".format(
            os.path.basename(path), number, function, cell, shape))
    out.append("| **{}** | | | |".format(len(rows)))
    return "\n".join(out)


def missed(root=None, coverage=None, update=False):
    """Compare §12's table with a coverage run; ``--update`` writes it."""
    if not coverage:
        print("inventory_check.py: error: missed needs --coverage <file>",
              file=sys.stderr)
        return 2
    if not os.path.isfile(coverage):
        print("inventory_check.py: error: {} is not there".format(coverage),
              file=sys.stderr)
        return 2
    doc_path = os.path.join(root or REPO, "docs", "inventory.md")
    text = document(doc_path)
    rows = missed_lines(root, coverage)
    want = render_missed(root, coverage)
    if MISSED_BEGIN not in text or MISSED_END not in text:
        print("missed: the document has no `missed` block")
        return 1
    have = text[text.index(MISSED_BEGIN) + len(MISSED_BEGIN):
                text.index(MISSED_END)].strip()
    missing = unexplained_shapes(rows)
    unused = unused_shapes(rows, measured_modules(coverage))
    if missing:
        print("missed: {} statements no run executes, {} of them unexplained"
              .format(len(rows), len(missing)))
        for path, number, function in missing:
            print("  {}:{} in {} -- no shape in MISSED_SHAPES".format(
                os.path.basename(path), number, function))
        return 1
    if unused:
        print("missed: {} statements no run executes, all explained, but "
              "MISSED_SHAPES has {} entry(s) no line needs".format(len(rows), len(unused)))
        for module, function in unused:
            print("  {} {} -- the line is covered or gone".format(module, function))
        return 1
    tint = {}
    for path, _number, function, _statement in rows:
        shape = missed_shape(path, function)[0]
        tint[shape] = tint.get(shape, 0) + 1
    legend = ", ".join("{} {}".format(tint[key], key)
                       for key in sorted(tint))
    if have == want:
        if rows:
            print("missed: {} statements no run executes, all explained ({}), "
                  "and the table is this run".format(len(rows), legend))
        else:
            #: round 224: an empty table is the answer, and it is said so
            print("missed: no statement of the package or the plugin file is "
                  "left out, and the table is this run")
        return 0
    if update:
        text = (text[:text.index(MISSED_BEGIN) + len(MISSED_BEGIN)]
                + "\n\n" + want + "\n\n" + text[text.index(MISSED_END):])
        with open(doc_path, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("missed: rewrote the block of docs/inventory.md ({} statements)"
              .format(len(rows)))
        return 0
    print("missed: the table in docs/inventory.md is stale -- run --update")
    return 1


def executed(root, coverage):
    """``[(file, line, name)]``: definitions whose every statement is unmeasured.

    Round 191 measured this once by hand -- the coverage JSON says which lines
    ran, the syntax tree says which definition a line belongs to -- and the
    answer was ten, one of them dead code and nine that a test had never called.
    A definition with no line that ever executes is the strongest form of "no
    run has taken this path": the docstring, the branches, the return value and
    the arguments are all unproven at once, and the reach walk (§9.6) cannot see
    it when the name is one that another function also has.

    The measurement needs the coverage of a real run, so it is a command of its
    own rather than one of the six static walks::

        python3 -m coverage run --branch --source=pyclassinformer,pyclassinformer_plugin \
            --data-file=/tmp/cov.dat tests/run_tests.py
        python3 -m coverage json --data-file=/tmp/cov.dat -o /tmp/cov.json
        python3 tools/inventory_check.py executed --coverage /tmp/cov.json

    A file is matched by its base name: coverage writes the paths it was given,
    and the two commands can be run from different folders.
    """
    with open(coverage, encoding="utf-8") as handle:
        data = json.load(handle)
    missed = {}
    for name, entry in (data.get("files") or {}).items():
        missed[os.path.basename(name)] = set(entry.get("missing_lines") or ())
    found = []
    for path in sources(root or REPO):
        name = os.path.basename(path)
        if name not in missed:              # not measured: not this command's business
            continue
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        owners = owner_names(tree)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            lines = {stmt.lineno for stmt in ast.walk(node)
                     if isinstance(stmt, ast.stmt)
                     and not isinstance(stmt, ast.Expr)
                     and stmt.lineno != node.lineno}
            if lines and lines <= missed[name]:
                found.append((relative(root, path), node.lineno,
                              owners.get(node, node.name)))
    return sorted(found)


def missing(root, command):
    """The first file this command reads that is not there, or ``None``.

    Pointed at a folder that is not the repository -- the wrong ``--root``, or
    a checkout where the document has not been written -- both commands used to
    end in the ``FileNotFoundError`` of the first ``open()`/``listdir()``: a
    traceback with a line number in this file, which says nothing about what is
    wrong.  It names the file it wanted instead (round 188).
    """
    wanted = [os.path.join("docs", "inventory.md")]
    if command == "check":
        wanted.extend([os.path.join("pyclassinformer"), "pyclassinformer_plugin.py"])
    for name in wanted:
        if not os.path.exists(os.path.join(root or REPO, name)):
            return name
    return None


def reached(root, coverage):
    """The ``executed`` command: name the definitions no measured line reaches.

    Exit 1 when there is one, and say which -- a definition whose body never
    runs is either dead code (§3 of the document) or a test nobody wrote, and
    both are worth a round.  Exit 2 for the two ways the command can be pointed
    at nothing: no ``--coverage``, or a file that is not there.
    """
    if not coverage:
        print("inventory_check.py: error: executed needs --coverage <file>",
              file=sys.stderr)
        return 2
    if not os.path.isfile(coverage):
        print("inventory_check.py: error: {} is not there".format(coverage),
              file=sys.stderr)
        return 2
    found = executed(root, coverage)
    for where, line, name in found:
        print("  ? {}:{} {} -- no line of its body was measured".format(
            where, line, name))
    print("executed: {} definitions, {} with no measured line".format(
        len(set((where, name) for where, _line, name in found)), len(found)))
    return 1 if found else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?", default="check",
                        choices=("check", "counts", "executed", "branches",
                                 "lists", "missed"))
    parser.add_argument("--update", action="store_true",
                        help="rewrite the block of docs/inventory.md")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--root", default=None,
                        help="read another checkout (the tests use this)")
    parser.add_argument("--coverage", default=None,
                        help="the coverage JSON the executed command reads")
    arguments = parser.parse_args(argv)
    if arguments.command == "executed":
        return reached(arguments.root, arguments.coverage)
    absent = missing(arguments.root, arguments.command)
    if absent is not None:
        print("inventory_check.py: error: {} does not look like the repository"
              " root: {} is not there".format(arguments.root or REPO, absent),
              file=sys.stderr)
        return 2
    if arguments.command == "counts":
        return counts(arguments.root, arguments.update)
    if arguments.command == "branches":
        return branches(arguments.root, arguments.coverage, arguments.update)
    if arguments.command == "missed":
        return missed(arguments.root, arguments.coverage, arguments.update)
    if arguments.command == "lists":
        for line in four_lists(arguments.root, arguments.verbose):
            print(line)
        return 0
    return check(arguments.root, arguments.verbose)


if __name__ == "__main__":
    raise SystemExit(main())
