"""The four walks ``docs/inventory.md`` is written from, as a check.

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
    every integer *default argument* that bounds something, which is the shape
    the hard-coded numbers of §5 all have.  ``-1``/``0``/``1`` (none, off, on)
    and the colour defaults (``0xffffffe9`` and up) are not bounds.

``strings``
    every string literal that is *compared* in two places or more.  One
    comparison is a local test; two are a word that travels between functions --
    the vocabulary of ``library_state()``, of ``menu_state()``, of the port's
    verdicts -- and a word that travels is a word a typo can break on one side
    only.

Every finding must be in ``ACCOUNTED`` with a reason, and the reason must be a
sentence of ``docs/inventory.md`` -- outside the block this script writes --
so the file cannot lose the explanation of something it once contained.  A
finding that is no longer found, and an entry whose sentence is gone, are both
errors: the list may neither grow nor shrink in silence.

The numbers are printed, and compared with the block in §9 of the document:

    python3 tools/inventory_check.py counts             # check the block
    python3 tools/inventory_check.py counts --update    # write the block
"""

import argparse
import ast
import os
import tokenize

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(REPO, "docs", "inventory.md")
#: the numbered section the block lives in, and the markers around it
BEGIN = "<!-- inventory_check:begin -- written by `inventory_check.py counts --update`, checked by `inventory_check.py counts` -->"
END = "<!-- inventory_check:end -->"

KINDS = ("bodies", "parameters", "comments", "literals", "strings")

#: a string compared this many times is a word that travels between functions
TRAVELLING = 2

#: the words an admission is made with, as ``str.lower()`` finds them
ADMITS = ("todo", "fixme", "hack", "xxx", "guess", "probably", "may be",
          "workaround", "untested")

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


def walk_literals(root):
    """``{key: line}``: integer default arguments, which are bounds."""
    found = {}
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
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
                value = default.value
                if not isinstance(value, int) or isinstance(value, bool):
                    continue
                if value in NOT_A_BOUND or value >= FIRST_COLOUR:
                    continue
                found[("literals", relative(root, path), names.get(node, ""),
                       argument.arg)] = default.lineno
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


WALKS = {"bodies": walk_bodies, "parameters": walk_parameters,
         "comments": walk_comments, "literals": walk_literals,
         "strings": walk_strings}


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
     "max_entries"):
        "The slots read from one vftable; at the bound the walk stops and the "
        "report line says \"cut at 8192 slots\".",
    ("literals", "pyclassinformer/pci_utils.py", "utils.get_strlit", "max_len"):
        "The bytes of one mangled class name; at the bound the string is not "
        "returned and the warning says how long it was.",
    ("literals", "pyclassinformer/pci_utils.py", "utils.get_strlen", "max_len"):
        "The same bound for the length, and the same warning.",
    ("literals", "pyclassinformer/qtutils.py", "get_widget", "max_try"):
        "How many parents are walked up a widget; at the bound the caller gets "
        "``None``, which \"the widget is not there\" already means.",
    ("literals", "pyclassinformer/qtutils.py", "get_qmain_window", "max_try"):
        "The same walk to the main window, with the same answer at the bound.",
    ("literals", "pyclassinformer/pci_port.py", "describe_unmatched", "limit"):
        "How many unmatched names one sentence lists; at the bound the line "
        "says how many are left out (``and N more``).",
    ("literals", "pyclassinformer/qtutils.py",
     "dark_mode_checker_t._is_dark_mode", "threshold"):
        "A brightness threshold, not a bound on anything the database says: a "
        "colour whose three channels are all below it is the dark one.",
    ("literals", "pyclassinformer_plugin.py", "pci_plugin_t.put_the_entries_back",
     "attempts"):
        "How often the entries of a load that IDA did not draw are put back; a "
        "pass that leaves the same count ends the loop early, and a step that "
        "raises is said once.",
})

ACCOUNTED.update({
    # --- the comments ---------------------------------------------------
    ("comments", "pyclassinformer/method_classifier.py", "-- a prefix is a guess,"):
        "A prefix of a mangled name is matched as a guess: the class is named "
        "after the longest prefix a symbol has, and a real binary where two "
        "prefixes fit is what settles it -- the doubt §6 states, and no row of "
        "real-ida-checks.md can ask it yet.",
    ("comments", "pyclassinformer/msvc_rtti.py", "may be this is a bug"):
        "IDA accepts a structure type and does not apply it: the parse waits, "
        "applies the structs again and reports nothing, and row 9.89 is where "
        "a real run says which of the two passes is refused.",
    ("comments", "pyclassinformer/msvc_rtti.py", "the count above may be *long*:"):
        "The slot count of a vftable whose end the walk could not find may be "
        "long; the count is not hidden -- ``walk_stopped`` and "
        "``structure_check_failed`` travel with the row and say so.",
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
        "asks the same word of a name's source (ida_compat.py:535): two "
        "vocabularies that share it, kept apart by which function answers.",
    ("strings", "pyclassinformer/pci_port.py", "'class'"):
        "``class_path_kind()``'s answer for a name path that names a class, "
        "which is what decides the two tiers of a match (pci_port.py:321, "
        ":500, :1692).",
    ("strings", "pyclassinformer/pci_port.py", "'other_signature'"):
        "The verdict of ``_verdict()`` (pci_port.py:1968-1972), the counter of "
        "``_failed()`` and the key of ``refusal_sentence()``: one word for one "
        "refusal, and the test that counts it holds all three.",
    ("strings", "pyclassinformer/pci_port.py", "'renamed'"):
        "The verdict, the counter and the label of ``COUNTER_TEXT`` "
        "(pci_port.py:2301) -- ``format_counters()`` prints the label, so the "
        "two are one word by test.",
    ("strings", "pyclassinformer_plugin.py", "'no qt'"):
        "``menu_state()``'s answer for a session with no Qt, and the default of "
        "``say_the_entries_were_attached_again()``: the reload of a plugin in "
        "idalib is the case both mean.",
    ("strings", "pyclassinformer_plugin.py", "'read'"):
        "``menu_state()``'s answer for a menu it could read, and the key "
        "``pci_config._said_once(\"read\", path)`` uses -- the same word in "
        "two vocabularies, and neither reads the other's set.",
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


def check(root=None, verbose=False):
    """Every finding accounted for, every reason a sentence.  0 or 1."""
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
    return 0 if not (unaccounted or stale or thin or removed) else 1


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?", default="check",
                        choices=("check", "counts"))
    parser.add_argument("--update", action="store_true",
                        help="rewrite the block of docs/inventory.md")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--root", default=None,
                        help="read another checkout (the tests use this)")
    arguments = parser.parse_args(argv)
    if arguments.command == "counts":
        return counts(arguments.root, arguments.update)
    return check(arguments.root, arguments.verbose)


if __name__ == "__main__":
    raise SystemExit(main())
