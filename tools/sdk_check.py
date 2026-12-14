#!/usr/bin/env python3
"""Check this repository against a checkout of the IDA SDK.

The offline suite models IDAPython, so it can only prove that the plugin is
consistent with the model.  This script is the other direction: it compares the
plugin, the model and the documentation with the real SDK.  It needs a checkout
of ``github.com/HexRaysSA/ida-sdk`` at the commit the documentation names
(``04c0a98``, the "IDA 9.5.0" update); point ``--sdk`` at its ``src`` directory:

    git clone https://github.com/HexRaysSA/ida-sdk /tmp/ida-sdk
    git -C /tmp/ida-sdk checkout 04c0a98
    python3 tools/sdk_check.py --sdk /tmp/ida-sdk/src

Eleven checks, each of which the documentation cites, and a twelfth (``counts``)
that checks the documentation -- one of the eleven, ``unknowns``, is the other
ten's remainder gathered into one table (round 231):

``arguments``
    Every parameter the model (``tests/mock_ida/``) declares and never reads,
    against the §4.30 list of the ones that are allowed to go unread.

``calls``
    Every ``ida_xxx.name(...)``/``idc.name(...)`` call in ``pyclassinformer/``
    against the Python signature the SDK spells out (``apidoc/ida_*.py`` and
    ``pywraps/py_*.py``): too many positional arguments, a missing required
    argument, an unknown keyword.  Also sweeps every *function* the plugin
    calls for a deprecation note in its header, and says which of those call
    sites only run on an IDA that lacks the documented replacement (§4.29).

``surface``
    Every name the model (``tests/mock_ida/``) exposes against the 9.5 export
    list (``api_contents.brief``) and the headers: a name only the model has
    must be a documented model-only name.

``constants``
    Every integer constant the model defines against ``#define``/``const``/
    ``enum`` in the headers -- and every uppercase name it defines that is *not*
    an integer, because a name that should be a number and is a tuple instead is
    the class of defect round 163 found by hand (§4.100).

``signatures``
    Every callable the model (``tests/mock_ida/``) defines against the Python
    signature the SDK documents: a different number of *required* arguments is a
    hard error (the model accepts a call IDA rejects, or rejects one it takes),
    different parameter names are printed for a human (they matter to a keyword
    caller).

``coverage``
    Every IDAPython name the plugin calls against the *documentation*: a name
    that appears nowhere in ``docs/`` is a hole in the audit (§4.28).

``citations``
    Every ``file.hpp:line`` citation in the documentation, the plugin and the
    tests against the SDK: the line has to exist (a hard error otherwise), and
    it has to be a line a reader can check -- a header line that names a symbol
    that header's module exports, or the comment for the parameter the citing
    sentence names (§4.32).

``form``
    The options dialog's format string, compiled by the SDK's own
    ``pywraps/py_kernwin_askform.py`` -- imported under the mock ``ida_*``
    modules -- against the string the mock's model of ``CompileEx()`` writes:
    the two have to agree character for character, and the SDK's string has to
    give every field its own id, one ``%/`` and no colon in a label (§4.97).

``controls``
    The mock's two group controls against the SDK's own classes, six writes
    deep: a radio item, a checkbox item and the integer a group holds.  A
    radio item has no "off" -- the SDK's setter ignores its argument and
    selects the item (``py_kernwin_askform.py:387-393``) -- and the mock kept
    one flag per item, which is how the dialog came to open on the wrong
    search area (§4.99).

``counts``
    The numbers the checks print against the block in ``docs/`` that quotes
    them verbatim, so the tables in the documentation cannot go stale without
    the script saying so.  ``--update`` rewrites the block (§4.33).

The script is stdlib only, so it runs anywhere Python 3.8+ does.  The exit
status is 1 when a check finds a problem, 0 otherwise.
"""

import argparse
import ast
import collections
import contextlib
import glob
import io
import itertools
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def local_files(root=None):
    """The ``.py`` files a document may cite that belong to this repository.

    It was a hand-written set of twenty-two names until round 192, and a round
    that cited a *test* -- ``test_utils.py:447-453`` in §5 of
    `docs/inventory.md` -- was reported as "no such file in the SDK": the tool
    builds the vocabulary of SDK names from the headers, and any other name with
    a line number was assumed to be one.  The folders are the list instead, so a
    test file, a tool and a new module are covered the day they appear::

        pyclassinformer/*.py  tools/*.py  tests/*.py  pyclassinformer_plugin.py

    ``tests/mock_ida/`` is deliberately **not** in it.  Its modules are *called*
    ``idc.py``, ``ida_kernwin.py``, ``idautils.py``, and a document that writes
    ``apidoc/ida_kernwin.py:236`` or ``python/idc.py:4130`` is citing the SDK's
    Python layer -- which this tool does resolve, and which has to stay in the
    SDK's half of the question.
    """
    names = {"pyclassinformer_plugin.py"}
    for folder in ("pyclassinformer", "tools", "tests"):
        directory = os.path.join(root or REPO, folder)
        if not os.path.isdir(directory):
            continue
        for name in os.listdir(directory):
            if name.endswith(".py"):
                names.add(name)
    return names


#: kept as a name other rounds and tests read
LOCAL_FILES = local_files()


class Sdk(object):
    def __init__(self, root):
        self.root = root
        self.include = os.path.join(root, "include")
        self.idapython = os.path.join(root, "plugins", "idapython")
        self._files = {}
        self._by_name = None
        self._brief = None

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def lines(self, path):
        if path not in self._files:
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    self._files[path] = f.read().split("\n")
            except OSError:
                self._files[path] = None
        return self._files[path]

    def by_name(self, name):
        """Find a file of the SDK: by relative path when one is given, else by base name.

        A citation may name the directory (``apidoc/ida_typeinf.py:298``), and it
        has to be resolved to *that* file: ``ida_typeinf.py`` exists in both
        ``apidoc/`` and ``python/``, and they are different files (round 74).
        """
        if self._by_name is None:
            self._by_name = {}
            self._by_path = {}
            for base, _dirs, files in os.walk(self.root):
                for filename in files:
                    path = os.path.join(base, filename)
                    self._by_name.setdefault(filename, path)
                    relative = os.path.relpath(path, self.root).replace(os.sep, "/")
                    self._by_path[relative] = path
        if "/" in name:
            # The citation may name the path from the SDK root or from above it
            # (`src/plugins/idapython/python/init.py`), so the longest suffix
            # that exists in the tree wins.
            parts = name.split("/")
            for index in range(len(parts) - 1):
                suffix = "/".join(parts[index:])
                if suffix in self._by_path:
                    return self._by_path[suffix]
                matches = [path for relative, path in self._by_path.items()
                           if relative.endswith("/" + suffix)]
                if matches:
                    return sorted(matches, key=len)[0]
            return None
        return self._by_name.get(name)

    def headers(self):
        """Every C/C++ header of the SDK (``*.hpp`` and the few plain ``.h``)."""
        return sorted(glob.glob(os.path.join(self.include, "*.hpp"))
                      + glob.glob(os.path.join(self.include, "*.h")))

    def brief(self):
        """The export list, read once: `name_route` asks it per name (round 76)."""
        if self._brief is None:
            path = self.path("plugins", "idapython", "api_contents.brief")
            with open(path, encoding="utf-8", errors="replace") as f:
                self._brief = set(f.read().split())
        return self._brief


def plugin_sources():
    """The package's modules *and* the plugin file IDA loads (round 112)."""
    return sorted(glob.glob(os.path.join(REPO, "pyclassinformer", "*.py"))) \
        + [os.path.join(REPO, "pyclassinformer_plugin.py")]


def read_text(path):
    """The text of ``path``, with the file closed.

    Every reader of this tool used to write ``open(path, ...).read()``, which
    leaves the handle to the garbage collector: on Windows, where IDA runs, the
    file stays locked until then, and the warning shows up in a run of the
    suite as ``ResourceWarning: unclosed file`` (round 181).
    """
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def mock_sources():
    return sorted(glob.glob(os.path.join(REPO, "tests", "mock_ida", "*.py")))


def doc_sources():
    paths = [os.path.join(REPO, "README.md"),
             os.path.join(REPO, "tests", "README.md")]
    paths += sorted(glob.glob(os.path.join(REPO, "docs", "*.md")))
    return paths


# --------------------------------------------------------------------------
# calls
# --------------------------------------------------------------------------
#: a SWIG template placeholder (``python/idaapi.py`` starts with ``${IMPORTS}``)
#: and a SWIG guard block: neither is Python, and both have to go before the
#: file can be read as Python.
TEMPLATE = re.compile(r"\$\{[A-Za-z_]+\}|<%!.*?%>", re.S)


def harvest_signatures(sdk, unparsed=None):
    """The Python signatures the SDK spells out: {module.name: (args, required)}.

    ``unparsed``, when given, collects the ``file:line`` of every Python file of
    the SDK that could not be read: a file the harvester skips in silence is a
    hole in `calls` and `signatures` that neither check can report (round 75).
    """
    signatures = {}
    for path in glob.glob(os.path.join(sdk.idapython, "apidoc", "ida_*.py")):
        module = os.path.basename(path)[:-3]
        try:
            tree = ast.parse(TEMPLATE.sub(
                " ", read_text(path)))
        except SyntaxError as problem:
            if unparsed is not None:
                unparsed.append((os.path.relpath(path, sdk.idapython).replace(os.sep, "/"),
                                 problem.lineno))
            continue
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                signatures[module + "." + node.name] = _signature(node)
            elif isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if isinstance(sub, ast.FunctionDef):
                        signatures["%s.%s.%s" % (module, node.name, sub.name)] = _signature(sub)
    # The Python layer itself: idc.py and idautils.py are hand-written and carry
    # the real signatures (``def get_bytes(ea, size, use_dbg=False)``), which is
    # where an ``idc.*`` caller has to be checked.  ``setdefault``: an apidoc
    # signature wins when both exist.
    for path in glob.glob(os.path.join(sdk.idapython, "python", "*.py")):
        module = os.path.basename(path)[:-3]
        text = TEMPLATE.sub(" ", read_text(path))
        try:
            tree = ast.parse(text)
        except SyntaxError as problem:
            if unparsed is not None:
                unparsed.append((os.path.relpath(path, sdk.idapython).replace(os.sep, "/"),
                                 problem.lineno))
            continue
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                signatures.setdefault(module + "." + node.name, _signature(node))
            elif isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if isinstance(sub, ast.FunctionDef):
                        signatures.setdefault(
                            "%s.%s.%s" % (module, node.name, sub.name), _signature(sub))
    # The SWIG fragments are not plain Python (they carry <%! ... %> guards), so
    # only the top-level functions of a py_*.py file are read -- and, since round
    # 207, the classes too: `Choose` is a plain Python class there
    # (`py_kernwin_choose.py:5`), and without its methods no `Choose` callback
    # could be compared with anything.
    for path in glob.glob(os.path.join(sdk.idapython, "pywraps", "py_*.py")):
        text = TEMPLATE.sub(" ", read_text(path))
        try:
            tree = ast.parse(text)
        except SyntaxError as problem:
            if unparsed is not None:
                unparsed.append((os.path.relpath(path, sdk.idapython).replace(os.sep, "/"),
                                 problem.lineno))
            continue
        module = os.path.basename(path)[:-3]
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                signatures.setdefault(module + "." + node.name, _signature(node))
            elif isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if isinstance(sub, ast.FunctionDef):
                        signatures.setdefault(
                            "%s.%s.%s" % (module, node.name, sub.name), _signature(sub))
    return signatures


def _signature(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names, max(len(names) - len(args.defaults), 0), bool(args.vararg)


def call_sites():
    """Every ``ida_x.name(...)``/``idc.name(...)`` call in the plugin."""
    sites = []
    for path in plugin_sources():
        tree = ast.parse(read_text(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
                    and (func.value.id.startswith("ida_") or func.value.id == "idc"):
                sites.append((os.path.basename(path), node.lineno,
                              func.value.id + "." + func.attr, node))
    return sites


#: `module` -> the names its Python source binds, per SDK root (round 76)
_PYTHON_NAMES = {}


def python_names(sdk, module):
    """The names the SDK's Python source binds in a module.

    `add_struc` is not in `api_contents.brief` and not in `bytes.hpp`; it is
    the Python layer's own name (`apidoc/ida_bytes.py`), and `idc.jumpto` is an
    *alias* -- `jumpto = ida_kernwin.jumpto` (python/idc.py:573) -- which no
    `def` scan finds (round 76).
    """
    key = (sdk.idapython, module)
    if key in _PYTHON_NAMES:
        return _PYTHON_NAMES[key]
    names = set()
    for relative in (("python", module + ".py"), ("apidoc", module + ".py"),
                     ("pywraps", "py_" + module + ".py")):
        path = os.path.join(sdk.idapython, *relative)
        if not os.path.isfile(path):
            continue
        text = TEMPLATE.sub(" ", read_text(path))
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.Assign):
                names.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names.add(node.target.id)
    _PYTHON_NAMES[key] = names
    return names


def name_route(sdk, key):
    """Where the SDK says a name exists: `export`, `header`, `python` or None.

    `calls` used to test the export list only, and only for `ida_*` modules, so
    every `idc.` call passed without being looked at: `idc` has no entry in
    `api_contents.brief` at all (round 76).
    """
    module, _, func = key.partition(".")
    if key in sdk.brief():
        return "export"
    path = None
    if module.startswith("ida_"):
        path = sdk.by_name(module[4:] + ".hpp") or sdk.by_name(module + ".hpp")
    if path and re.search(r"\b" + re.escape(func) + r"\s*\(",
                          "\n".join(sdk.lines(path) or [])):
        return "header"
    if func in python_names(sdk, module):
        return "python"
    return None


def shipped_modules(sdk):
    """The module names the SDK ships: the export list plus its Python files."""
    modules = {entry.split(".")[0] for entry in sdk.brief()}
    for directory in ("apidoc", "python"):
        for path in glob.glob(os.path.join(sdk.idapython, directory, "*.py")):
            modules.add(os.path.basename(path)[:-3])
    return modules


def sdk_types(sdk):
    """``ida_typeinf.tinfo_t`` -> a type: the export list spells out its members.

    ``tinfo_t()`` is a call, but no ``apidoc`` gives a class a signature, so
    comparing it would be comparing a constructor with a function (round 75).
    """
    return {entry.rsplit(".", 1)[0] for entry in sdk.brief() if entry.count(".") >= 2}


#: The C++ prototype of a function names the parameters the Python binding turns
#: into the *return value*: a leading ``qstring *`` (SWIG maps the out-parameter
#: to a returned string) or a leading ``char *buf, size_t bufsize`` pair (the
#: same for the C-style calls).  ``get_func_name(qstring *out, ea_t ea)``
#: (``funcs.hpp:516``) is ``ida_funcs.get_func_name(ea)`` in Python, and
#: ``get_file_type_name(char *buf, size_t bufsize)`` (``loader.hpp:501``) takes
#: no argument at all there (round 130).
RETURN_BUFFER = ("qstring *", "char *")


def split_parameters(text):
    """``"a, b=0"`` -> ``["a", "b=0"]``: a comma inside ``<>``, ``()`` or quotes is not a split."""
    parts, depth, current, quote = [], 0, [], None
    for char in text:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            current.append(char)
            continue
        if char in "([{<":
            depth += 1
        elif char in ")]}>":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    tail = "".join(current)
    if tail.strip():
        parts.append(tail)
    return parts


def declaration_shape(text, drop_buffer=True):
    """``(parameters, required, vararg)`` of ``(a, b=0)``, or None if unreadable.

    ``drop_buffer`` takes the return-value parameter(s) off the front
    (``RETURN_BUFFER``): a prototype is what the header says, a Python call is
    what the binding offers, and the two differ by exactly that buffer.
    """
    inner = (text or "").strip()
    if not inner.startswith("(") or not inner.endswith(")"):
        return None
    parts = [part.strip() for part in split_parameters(inner[1:-1])]
    if len(parts) == 1 and parts[0] in ("", "void"):
        return (0, 0, False)
    if drop_buffer and parts:
        if parts[0].startswith(RETURN_BUFFER[0]) and "*" in parts[0]:
            parts = parts[1:]
        elif (len(parts) >= 2 and parts[0].startswith(RETURN_BUFFER[1])
              and "*" in parts[0] and parts[1].startswith("size_t")):
            parts = parts[2:]
    vararg, count, required = False, 0, 0
    for part in parts:
        if "..." in part:
            vararg = True
            continue
        count += 1
        if "=" not in part:
            required += 1
    return (count, required, vararg)


#: the markers a line carries when it declares or defines a function of the API
DECLARATION_MARKERS = ("ida_export", "idaman", "idaapi", "inline")


def header_path(sdk, module):
    """The header of an ``ida_xxx`` module: ``ida_kernwin`` -> ``kernwin.hpp``."""
    if not module.startswith("ida_"):
        return None
    return sdk.by_name(module[4:] + ".hpp") or sdk.by_name(module + ".hpp")


def header_index(sdk, module):
    """``{function: [shape]}`` of one header, read once and remembered on the sdk.

    One pass over the header, because two questions ask it: the 317 call sites
    and the 75 names both the header and the Python layer describe (round 130).  Only a statement on a line that carries a declaration marker
    (``ida_export``, ``idaman``, ``idaapi``, ``inline``) is read, and only its
    *first* ``name(`` -- the declared function, not a call inside its body
    (``inline bool idaapi is_code_ea(...) { return is_code(...); }`` declares
    ``is_code_ea``).
    """
    index = getattr(sdk, "_declarations", None)
    if index is None:
        index = sdk._declarations = {}
    path = header_path(sdk, module)
    if path in index:
        return index[path]
    text = sdk.lines(path) if path else None
    found = {}
    for position, line in enumerate(text or []):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        if not any(marker in line for marker in DECLARATION_MARKERS):
            continue
        match = re.search(r"([A-Za-z_]\w*)\s*\(", line)
        if not match:
            continue
        window = " ".join(text[position:position + 12])
        begin = window.find("(", match.start())
        depth, quote = 0, None
        for offset in range(begin, len(window)):
            char = window[offset]
            if quote:
                if char == quote:
                    quote = None
                continue
            if char in "\"'":
                quote = char
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    shape = declaration_shape(window[begin:offset + 1])
                    if shape is not None:
                        shapes = found.setdefault(match.group(1), [])
                        if shape not in [s[:3] for s in shapes]:
                            shapes.append(shape + (position + 1,))
                    break
    index[path] = found
    return found


def header_declarations(sdk, key):
    """Every statement of the header that declares ``module.name``.

    Each one is ``(parameters, required, vararg, line)``, the shape
    ``declaration_shape()`` reads, so an overloaded name is a list of shapes: a
    call site fits when *some* declaration accepts it.  A declaration the reader
    cannot read is not guessed at, it is left out, and the site stays
    ``uncovered`` (the summary line counts those separately).
    """
    module = key.partition(".")[0]
    func = key.rpartition(".")[2]
    return header_index(sdk, module).get(func, [])


def header_fits(declarations, nargs):
    """Does ``nargs`` fit one of the declarations?  ``(True, None)`` or the reason."""
    for parameters, required, vararg, _line in declarations:
        if nargs > parameters and not vararg:
            continue
        if nargs < required:
            continue
        return True, None
    # the reason quotes the declaration that came closest: the one accepting the
    # most arguments (a call with too many) or the one requiring the fewest
    if any(nargs > parameters and not vararg
           for parameters, _required, vararg, _line in declarations):
        widest = max(parameters for parameters, _r, vararg, _l in declarations
                     if not vararg)
        return False, "too many positional: %d > %d" % (nargs, widest)
    fewest = min(required for _p, required, _v, _l in declarations)
    return False, "missing argument: %d < %d" % (nargs, fewest)


#: The C++ functions the Python layer offers under a name of their own.  A
#: ``pywraps/py_<stem>.hpp`` defines them and a ``swig/<stem>.i`` renames one
#: into the place of a function it ``%ignore``d (`%rename (validate_name)
#: py_validate_name;`, name.i:70-71).
WRAPPER_DEFINITION = re.compile(
    r"PyObject\s*\*\s*(py_\w+)\s*\(([^;{]*?)\)\s*\{", re.S)
WRAPPER_RENAME = re.compile(r"%rename\s*\(\s*(\w+)\s*\)\s*(py_\w+)\s*;")


def wrapper_signatures(sdk):
    """{module.name: (parameters, required, vararg)} of the SWIG-level wrappers.

    ``ida_name.validate_name()`` is documented in Python nowhere: the C++
    ``validate_name()`` takes a ``qstring *`` (name.hpp:166-169) and is
    ``%ignore``d, and what Python gets is ``py_validate_name()``
    (pywraps/py_name.hpp:48-55), renamed in its place (swig/name.i:70-71).  With
    no signature to compare, the model's ``validate_name()`` was counted as a
    name the SDK does not answer for; the wrapper answers it, with the same
    three parameters the model has (round 216).
    """
    cached = getattr(sdk, "_wrapper_signatures", None)
    if cached is not None:
        return cached
    bodies = {}
    for path in glob.glob(os.path.join(sdk.idapython, "pywraps", "py_*.hpp")):
        stem = os.path.basename(path)[3:-4]                 # py_name.hpp -> name
        for match in WRAPPER_DEFINITION.finditer(read_text(path)):
            bodies[(stem, match.group(1))] = " ".join(match.group(2).split())
    found = {}
    for path in glob.glob(os.path.join(sdk.idapython, "swig", "*.i")):
        stem = os.path.basename(path)[:-2]                  # name.i -> name
        for match in WRAPPER_RENAME.finditer(read_text(path)):
            parameters = bodies.get((stem, match.group(2)))
            if parameters is None:
                continue
            shape = declaration_shape("(" + parameters + ")", drop_buffer=False)
            if shape is not None:
                found["ida_" + stem + "." + match.group(1)] = shape
    sdk._wrapper_signatures = found
    return found


def declaration_arity(sdk, key):
    """``(route, declarations)``: the C++ the model callable is generated from.

    A module-level function is declared in its module's header
    (``bool ida_export apply_tinfo(...)``), and a *method* is declared in the
    body of its class (``size_t get_size() const;`` inside ``class tinfo_t``) --
    the second is read from the class the model's key names
    (``ida_typeinf.tinfo_t.get_size``), which is why round 216 could say that a
    method is not read "without the class prefix" and round 217 can.
    """
    parts = key.split(".")
    if len(parts) == 2:
        return "header", header_declarations(sdk, key)
    if len(parts) == 3:
        return "class", class_declarations(sdk, parts[1]).get(parts[2], [])
    return "class", []


def model_fits_declaration(required, accepts, declarations):
    """May every call the model accepts be one the SDK accepts?

    The direction is the one a test suite needs: if the model takes
    ``apply_tinfo(ea, tif)`` and the prototype is ``(ea, tif, flags)`` with no
    default (typeinf.hpp:2795-2798), every test passes and the call fails in
    IDA.  A declaration fits when it requires no more than the model requires
    and accepts no fewer arguments than the model accepts; the shape is the
    Python-visible one, the leading return buffer already dropped
    (``declaration_shape()``, round 130).
    """
    for declaration in declarations:
        parameters, required_sdk, vararg = declaration[:3]
        if required_sdk <= required and (accepts <= parameters or vararg):
            return True, None
    fewest = min(declaration[1] for declaration in declarations)
    widest = max(declaration[0] for declaration in declarations)
    if required < fewest:
        return False, ("the model requires %d, the SDK requires %d"
                       % (required, fewest))
    return False, ("the model accepts %d, the SDK accepts %d"
                   % (accepts, widest))


def call_kind(key, signatures, modules, types):
    """Why a call site can or cannot be compared with a documented signature.

    ``compared`` -- the SDK documents the Python signature of this call;
    ``local`` -- it calls this repository's own ``ida_compat``, not IDAPython;
    ``type`` -- it constructs an SDK class, which no signature is documented for;
    ``uncovered`` -- an IDAPython function nobody documents in Python.  Such a
    call is still compared, with the C++ prototype in the module's header
    (``header_declarations()``, round 130): ``header`` is that comparison.
    """
    if key.split(".")[0] not in modules:
        return "local"
    if resolve_signature(key, signatures) is not None:
        return "compared"
    if key in types:
        return "type"
    return "uncovered"


def compare_call_sites(sdk, sites, signatures, modules, types):
    """Sort every call site by what could check it, and compare what can be.

    Returns ``(counts, problems, declarations, kinds)``.  A name no Python
    signature describes is compared with the C++ prototype in the module's header
    instead (round 130); ``declarations`` keeps what the header said for each
    name, and ``kinds`` says which comparison each name got.
    """
    problems, kinds = [], {}
    counts = {"compared": 0, "header": 0, "local": 0, "type": 0, "uncovered": 0}
    declarations = {}
    for name, lineno, key, node in sites:
        kind = call_kind(key, signatures, modules, types)
        if kind == "uncovered":
            if key not in declarations:
                declarations[key] = header_declarations(sdk, key)
            if declarations[key]:
                kind = "header"
        kinds[key] = kind
        counts[kind] += 1
        if kind == "header":
            fits, why = header_fits(declarations[key], len(node.args))
            if not fits:
                problems.append((name, lineno, key, "header: " + why))
            continue
        if kind != "compared":
            continue
        spec = resolve_signature(key, signatures)
        names, required, vararg = spec
        kwargs = [k.arg for k in node.keywords if k.arg]
        if not vararg and len(node.args) > len(names):
            problems.append((name, lineno, key, "too many positional: %d > %d"
                             % (len(node.args), len(names))))
        if len(node.args) < required:
            missing = [n for n in names[len(node.args):required] if n not in kwargs]
            if missing:
                problems.append((name, lineno, key, "missing argument: %s" % ", ".join(missing)))
        for keyword in kwargs:
            if keyword not in names:
                problems.append((name, lineno, key, "no such parameter: %s" % keyword))
    # a name no header declares is remembered as empty (so the header is asked
    # once) but it is not a declaration the report can quote
    return counts, problems, {key: shapes for key, shapes in declarations.items() if shapes}, kinds


def check_calls(sdk, verbose=False):
    unparsed = []
    signatures = harvest_signatures(sdk, unparsed)
    modules = shipped_modules(sdk)
    types = sdk_types(sdk)
    sites = call_sites()
    site_counts, problems, declarations, kinds = compare_call_sites(
        sdk, sites, signatures, modules, types)
    uncovered = [(name, lineno, key, len(node.args)) for name, lineno, key, node in sites
                 if kinds.get(key) == "uncovered"]

    # The module name of the Python binding is not always the header name:
    # ida_funcs -> funcs.hpp, ida_kernwin -> kernwin.hpp, ...
    deprecated, unknown = [], []
    idapython = {s[2] for s in sites if kinds.get(s[2]) != "local"}
    routes = {key: name_route(sdk, key) for key in idapython}
    for key in sorted(idapython):
        module, _, func = key.partition(".")
        if routes[key] is None:
            unknown.append(key)
        path = None
        if module.startswith("ida_"):
            path = sdk.by_name(module[4:] + ".hpp") or sdk.by_name(module + ".hpp")
        text = sdk.lines(path) if path else None
        if not text:
            continue
        for index, line in enumerate(text):
            if not (re.search(r"\b" + re.escape(func) + r"\s*\(", line)
                    and ("ida_export" in line or "IDA_DEPRECATED" in line)):
                continue
            # The marker is the macro in the declaration itself; the doc comment
            # above it is only quoted for the reader (a neighbouring
            # declaration's note is not this function's).
            if "IDA_DEPRECATED" in line:
                note = [l.strip(" /\\") for l in text[max(0, index - 14):index]
                        if "\\deprecated" in l]
                deprecated.append((key, os.path.basename(path), index + 1,
                                   note[-1] if note else ""))
            break

    print("calls: %d call sites: %d compared with a documented signature, "
          "%d compared with the header declaration, %d problems; %d call this "
          "repository's own module (not IDAPython), %d construct an SDK type, "
          "%d have neither (%d names)"
          % (len(sites), site_counts["compared"], site_counts["header"],
             len(problems), site_counts["local"], site_counts["type"],
             site_counts["uncovered"],
             len({key for key, kind in kinds.items() if kind == "uncovered"})))
    for name, lineno, key, why in problems:
        print("  %-22s:%-5d %-38s %s" % (name, lineno, key, why))
    # The rule the header comparison rests on -- a leading return buffer is not a
    # parameter of the Python binding -- can be tried where both layers describe
    # the same function: how often does it hold?  It does not have to hold
    # everywhere (SWIG also wraps varargs, keeps output parameters and picks an
    # overload), so this is evidence for the rule, not a claim about the binding.
    described = sorted(key for key in signatures
                       if key.count(".") == 1 and key.split(".")[0].startswith("ida_")
                       and header_declarations(sdk, key))
    agree = 0
    for key in described:
        names, required, vararg = resolve_signature(key, signatures)
        if (len(names), required, vararg) in [shape[:3] for shape in header_declarations(sdk, key)]:
            agree += 1
    print("calls: the prototype and the Python layer give the same shape for "
          "%d of the %d names both describe; the rest are the binding doing "
          "more than dropping a return buffer (varargs, output parameters, an "
          "overload)" % (agree, len(described)))
    #: Round 259: an empty list used to print "unknown: " -- a line whose last
    #: character is a space the reader cannot see, and one the whitespace walk
    #: found in the block of this document that quotes these lines verbatim.
    print("calls: %d called names: %d in the export list, %d only in the "
          "module's Python source, %d unknown%s"
          % (len(idapython), list(routes.values()).count("export") +
             list(routes.values()).count("header"),
             list(routes.values()).count("python"), len(unknown),
             (": " + ", ".join(unknown)) if unknown else ""))
    # The Python layer keeps a table of its own (round 230), and a name that
    # only that table knows is deprecated just as much as one the macro marks:
    # a call of it emits a ``DeprecationWarning`` on 9.5.  A name in neither
    # source is fine; a name in both is the two official answers agreeing.
    header_called = {key for key, _header, _line, _note in deprecated}
    extra, py_lines = python_layer_report(sdk, idapython, header_called)
    deprecated.extend(extra)
    verdicts = deprecated_verdicts(deprecated) if deprecated else {}
    fallback = [key for key, (verdict, _p) in verdicts.items() if verdict == "fallback"]
    print("calls: %d of the %d called functions carry a deprecation note "
          "(%d only in fallbacks for older IDAs, %d reached on this SDK):"
          % (len(deprecated), len(idapython), len(fallback),
             len(verdicts) - len(fallback)))
    for line in py_lines:
        print(line)
    if unparsed:
        print("calls: %d Python files of the SDK could not be read, so their "
              "signatures are missing:" % len(unparsed))
        for relative, lineno in unparsed:
            print("  ! %s:%s" % (relative, lineno))
    for key, header, lineno, note in deprecated:
        verdict = verdicts.get(key, ("?", []))[0]
        print("  %-34s %-5s %s:%d  %s"
              % (key, verdict, header, lineno, note[:80]))
        if verbose:
            for module, line, owner, in_fallback in verdicts.get(key, ("", []))[1]:
                print("        %-10s %s:%-5d %s"
                      % ("fallback" if in_fallback else "reached", module, line,
                         owner or "<module>"))
    if verbose:
        for name, lineno, key, nargs in uncovered:
            print("  no signature: %-22s:%-5d %s (%d args)" % (name, lineno, key, nargs))
        for key in sorted(declarations):
            if kinds.get(key) == "header":
                shapes = ", ".join("%d/%d" % (parameters, required)
                                   for parameters, required, _vararg, _line in declarations[key])
                print("  header: %-34s %s" % (key, shapes))
    return 1 if problems else 0


# --------------------------------------------------------------------------
# deprecated calls: reached on 9.5, or only in a fallback?
# --------------------------------------------------------------------------
def _exits(stmts):
    """Does every path through ``stmts`` leave the block?"""
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if isinstance(last, ast.If) and last.orelse:
        return _exits(last.body) and _exits(last.orelse)
    return False


def _call_name(node):
    """``foo`` or ``module.foo`` for a call, ``None`` for anything fancier."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id + "." + node.attr
    return None


def _getattr_names(body):
    """Names bound to ``getattr(module, "name", None)`` anywhere in ``body``."""
    names = set()
    roots = body if isinstance(body, list) else [body]
    for node in [child for root in roots for child in ast.walk(root)]:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            if _call_name(call.func) == "getattr" and len(call.args) == 3 \
                    and isinstance(call.args[2], ast.Constant) \
                    and call.args[2].value is None:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        names.add(target.id)
    return names


def _guard_shape(test, getattrs, guard_names):
    """Is this ``if`` asking "is the documented API there?"?

    Three shapes, and no others: ``hasattr(obj, "name")``, a call to a helper
    that is nothing but such a test (``pci_utils._has_segment_info()``), and
    ``name is not None`` for a ``name`` bound to ``getattr(obj, "x", None)``.
    Anything else -- a plain truth test, a comparison of two values -- is a
    decision the walk cannot read, and the calls under it stay "live".
    """
    if isinstance(test, ast.Call):
        name = _call_name(test.func)
        return name == "hasattr" or (name is not None and name.split(".")[-1] in guard_names)
    if isinstance(test, ast.Name):
        return test.id in getattrs
    if isinstance(test, ast.Compare) and len(test.ops) == 1 \
            and isinstance(test.ops[0], (ast.Is, ast.IsNot)) \
            and isinstance(test.comparators[0], ast.Constant) \
            and test.comparators[0].value is None \
            and isinstance(test.left, ast.Name):
        return test.left.id in getattrs
    if isinstance(test, ast.BoolOp):
        return any(_guard_shape(value, getattrs, guard_names) for value in test.values)
    return False


def _guard_functions(tree):
    """Module-level helpers that are only a guard: ``def has_x(): return hasattr(...)``."""
    guards = set()
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        body = list(node.body)
        if body and isinstance(body[0], ast.Expr) \
                and isinstance(body[0].value, ast.Constant) \
                and isinstance(body[0].value.value, str):
            body = body[1:]                     # a docstring is not a statement
        if len(body) == 1 and isinstance(body[0], ast.Return) \
                and body[0].value is not None \
                and _guard_shape(body[0].value, set(), set()):
            guards.add(node.name)
    return guards


class _FallbackWalk(object):
    """Marks the calls that only run when the documented API is missing.

    The idiom in this plugin is always the same::

        getter = getattr(ida_funcs, "get_func_cmt_ea", None)
        if getter is not None:
            return getter(ea, repeatable)      # the 9.5 path
        func = ida_funcs.get_func(ea)          # <- fallback
        ...

    or ``if _has_segment_info(): ... return ...`` followed by the fallback.  A
    region is a fallback when it is the ``else`` of such a guard, or when it
    comes after a guard whose branch always leaves the block.  A call the walk
    cannot place is **not** a fallback: guessing "fallback" is the dangerous
    direction, since it would excuse a call that does run on 9.5.
    """

    BLOCKS = ("body", "orelse", "finalbody")

    def __init__(self, module, tree):
        self.module = module
        self.guards = _guard_functions(tree)
        self.functions = {node.name for node in tree.body
                          if isinstance(node, ast.FunctionDef)}
        #: (line, dotted name) -> (owner, in a fallback region)
        self.sites = {}
        self._block([n for n in tree.body
                     if not isinstance(n, (ast.FunctionDef, ast.ClassDef))],
                    False, set(), "")
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                self._block(node.body, False, _getattr_names(node.body), node.name)

    def _block(self, stmts, fallback, getattrs, owner):
        for index, stmt in enumerate(stmts):
            if isinstance(stmt, ast.If) \
                    and _guard_shape(stmt.test, getattrs, self.guards):
                self._block(stmt.body, False, getattrs, owner)
                self._block(stmt.orelse, True, getattrs, owner)
                left = _exits(stmt.body) or _exits(stmt.orelse)
                self._block(stmts[index + 1:], True if left else fallback,
                            getattrs, owner)
                return
            for node in ast.walk(stmt):
                if isinstance(node, ast.Call):
                    name = _call_name(node.func)
                    if name is not None:
                        self.sites[(node.lineno, name)] = (owner, fallback)
            self._children(stmt, fallback, getattrs, owner)

    def _children(self, stmt, fallback, getattrs, owner):
        for field in self.BLOCKS:
            block = getattr(stmt, field, None)
            if isinstance(block, list) and block:
                self._block(block, fallback, getattrs, owner)
        for handler in getattr(stmt, "handlers", None) or []:
            self._block(handler.body, fallback, getattrs, owner)


def _analysis():
    """({(module, line, dotted name): (owner, fallback)}, fallback-only helpers)."""
    walks, functions = {}, {}
    for path in plugin_sources():
        module = os.path.basename(path)[:-3]
        tree = ast.parse(read_text(path))
        walk = _FallbackWalk(module, tree)
        walks[module] = walk
        functions[module] = walk.functions

    def target(name, module):
        """(module, function) for a call to one of the plugin's own functions."""
        short = name.split(".")[-1]
        if "." not in name:
            return (module, short) if short in functions[module] else None
        owner = name.split(".")[0]
        if owner in functions and short in functions[owner]:
            return (owner, short)
        return None

    # A helper that is only ever called from fallback regions is itself a
    # fallback; `pci_utils._view_from_segment` is reached from the `getseg()`,
    # `getnseg()` and `get_segm_by_name()` branches and from nowhere else.
    sites, called = {}, {}
    for module, walk in walks.items():
        for (line, name), (owner, fallback) in walk.sites.items():
            sites[(module, line, name)] = (owner, fallback)
            key = target(name, module)
            if key is not None:
                called.setdefault(key, []).append(fallback)
    fallback_only = {key for key, seen in called.items() if seen and all(seen)}
    return sites, fallback_only


#: The Python layer keeps a deprecation table of its own, and the header's
#: ``IDA_DEPRECATED`` macro cannot see it: ``pywraps/py_<stem>.py`` and
#: ``python/*.py`` pass a name through ``ida_idaapi._ida_deprecated(name,
#: "new_name")`` (the function was renamed), ``_ida_deprecated_class`` (the class
#: was) or ``_deprecated_overload`` (the declaration stays, but the argument type
#: this name used to take now emits a warning and dispatches elsewhere).  At the
#: pinned SDK 134 names are rewritten that way, 40 of them in ``ida_funcs`` and 36
#: in ``ida_frame`` alone (round 230).  The number is written in three places --
#: this comment, §4.180 of the document, and the line the report prints -- so
#: `check_pinned_table` compares all three: this comment said 125 for 21 rounds
#: and nothing read it (round 251).
PYTHON_RENAME = re.compile(
    r"^(?P<name>[\w.]+)\s*=\s*ida_idaapi\.(?P<kind>_ida_deprecated_class|_ida_deprecated)\(")
PYTHON_OVERLOAD = re.compile(r"_deprecated_overload\(\s*\n?\s*\"(?P<name>\w+)\"")


def python_deprecations(sdk):
    """``{(module, name): (kind, new name, "pywraps/py_funcs.py:33")}``.

    The module is the one the *Python* name lives in: ``pywraps/py_funcs.py`` is
    ``ida_funcs``, and ``python/idc.py`` is ``idc``.  A ``pywraps`` wrapper that
    renames a function onto itself (``%rename`` in the ``.i`` file) is not in
    here: only the three calls above are, because only they say *deprecated*.

    A name may be dotted -- ``tinfo_t.set_declalign = _ida_deprecated(...)``
    renames a member of an SDK class, not a module-level function -- and it is
    kept dotted, because a call site never reaches it as ``module.name``.
    """
    cached = getattr(sdk, "_pydeprecated", None)
    if cached is not None:
        return cached
    found = {}
    base = getattr(sdk, "idapython", None) or os.path.join(sdk.root, "plugins", "idapython")
    for folder in ("pywraps", "python"):
        for path in sorted(glob.glob(os.path.join(base, folder, "*.py"))):
            stem = os.path.basename(path)[:-3]
            module = "ida_" + stem[3:] if folder == "pywraps" and stem.startswith("py_") else stem
            where = "%s/%s" % (folder, os.path.basename(path))
            text = read_text(path)
            for lineno, line in enumerate(text.split("\n"), 1):
                match = PYTHON_RENAME.match(line.strip())
                if not match:
                    continue
                kind = "class" if "_class" in match.group("kind") else "rename"
                new = re.search(r'"([^"]+)"', line)
                found.setdefault((module, match.group("name")),
                                 (kind, new.group(1) if new else "", "%s:%d" % (where, lineno)))
            for match in PYTHON_OVERLOAD.finditer(text):
                lineno = text[:match.start()].count("\n") + 1
                found.setdefault((module, match.group("name")),
                                 ("overload", "", "%s:%d" % (where, lineno)))
    sdk._pydeprecated = found
    return found


def python_layer_report(sdk, called, header_called):
    """``(extra, lines)`` for the Python layer's own deprecation table (§4.180).

    ``called`` is every IDAPython name the plugin calls, ``header_called`` the
    ones the `IDA_DEPRECATED` walk already found.  ``extra`` holds the names
    only the Python layer knows, in the shape of the deprecation list
    (``key, file, line, note``), so they get a verdict and an exit status like
    the rest; ``lines`` is what the report prints.

    A member rename (``tinfo_t.set_declalign``) cannot be met as
    ``module.name`` by a call site, so it is asked of the package instead:
    ``package_mentions`` is the blunt rule of §4.161 -- it cannot tell one
    class's method from another name of the same spelling.
    """
    table = python_deprecations(sdk)
    called_deprecated = {key: table[(key.partition(".")[0], key.rpartition(".")[2])]
                         for key in sorted(called)
                         if (key.partition(".")[0], key.rpartition(".")[2]) in table}
    extra = []
    for key in sorted(called_deprecated):
        if key in header_called:
            continue
        _kind, replacement, where = called_deprecated[key]
        path, _, line = where.rpartition(":")
        extra.append((key, path, int(line),
                      "deprecated %s" % (replacement or "the old argument type")))
    members = sorted(name for (_module, name) in table if "." in name)
    classes = sorted(name for (_module, name), entry in table.items()
                     if entry[0] == "class")
    renamed = sum(1 for entry in table.values() if entry[0] == "rename")
    overloads = sum(1 for entry in table.values() if entry[0] == "overload")
    mentioned = package_mentions()
    reached = [name for name in members if mentioned.get(name.rpartition(".")[2])]
    model = _mock_names()
    in_model = [name for name in classes if name in model]
    lines = ["calls: the Python layer's own table rewrites %d names of the SDK "
             "(`_ida_deprecated`/`_ida_deprecated_class`/`_deprecated_overload`): "
             "%d functions renamed (%d of them a member of an SDK class), %d "
             "classes, %d overloads; %d of the %d called names are in it, %d only "
             "the table knows and %d only the header"
             % (len(table), renamed, len(members), len(classes), overloads,
                len(called_deprecated), len(called),
                len(set(called_deprecated) - header_called),
                len(header_called - set(called_deprecated)))]
    if reached or in_model:
        for name in reached:
            lines.append("  ! the package reads `%s`, which the Python layer "
                         "deprecates (%s)"
                         % (name, table[[key for key in table if key[1] == name][0]][2]))
        for name in in_model:
            lines.append("  ! the model exposes the class `%s`, which the Python "
                         "layer renamed" % name)
    else:
        lines.append("calls: %d of the %d member renames is a name the package "
                     "reads, and the model exposes %d of the %d renamed classes"
                     % (len(reached), len(members), len(in_model), len(classes)))
    return extra, lines


def deprecated_verdicts(deprecated):
    """{key: (verdict, [(module, line, owner, in_fallback), ...])}.

    ``verdict`` is ``"fallback"`` when every call site of the deprecated name
    only runs on IDAs that lack the documented replacement, and ``"live"``
    otherwise -- including when the walk could not place a site.
    """
    sites, fallback_only = _analysis()
    out = {}
    for key, _header, _lineno, _note in deprecated:
        places = []
        for module, line, name, _node in call_sites():
            if name != key:
                continue
            stem = module[:-3] if module.endswith(".py") else module
            owner, fallback = sites.get((stem, line, name), ("", False))
            if not fallback and (stem, owner) in fallback_only:
                fallback = True
            places.append((module, line, owner, fallback))
        if places:
            out[key] = ("fallback" if all(p[3] for p in places) else "live", places)
    return out


# --------------------------------------------------------------------------
# surface
# --------------------------------------------------------------------------
def _walk_names(body, module, owner, out):
    """Every name a module body (or a class body) defines, at any depth.

    ``if``/``try`` matter: the model puts a class under a ``try`` when the
    import it needs may be missing.  A ``def`` inside a ``def`` is not walked --
    a name that only exists while a call runs is not part of the model's
    surface.
    """
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            out.setdefault(node.name, (module, owner))
            if isinstance(node, ast.ClassDef):
                _walk_names(node.body, module, owner + node.name + ".", out)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isupper():
                    out.setdefault(target.id, (module, owner))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.target.id.isupper():
            out.setdefault(node.target.id, (module, owner))
        elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
            for field in ("body", "orelse", "finalbody"):
                _walk_names(getattr(node, field, None) or [], module, owner, out)
            for handler in getattr(node, "handlers", None) or []:
                _walk_names(handler.body, module, owner, out)


def _mock_name_sites():
    """``name -> (module, owner)`` for every name the model defines.

    The owner is the class a member belongs to (``Form.``), so a report can say
    *where* in the model a name lives.  The first site wins, so a name two
    classes both define is reported under one of them -- the model's names are a
    set, and a second ``_children`` is the same name as the first.
    """
    sites = {}
    for path in mock_sources():
        module = os.path.basename(path)[:-3]
        sites.setdefault(module, (module, ""))
        try:
            tree = ast.parse(read_text(path))
        except SyntaxError:
            continue
        _walk_names(tree.body, module, "", sites)
    return sites


def _mock_names():
    """Every module, function, class, member and constant the model defines.

    The walk used to read the module body and one level of a class body, which
    hid three names -- ``Form.FormChangeCb``, ``Form.RadGroupControl`` and
    ``Form.ChkGroupControl``, classes inside a class -- from every check that
    asks about the model's names: the same typo in one of them (a name IDA has,
    misspelt) left the report at 613 names and exit 0 (round 186).
    """
    return set(_mock_name_sites())


#: A name the model exposes, the SDK does not have, and no rule below explains,
#: with the reason it is allowed to be there.  Two names so far, both set rather
#: than written to: ``IDB_PATH`` is the path the tests move the session to, and
#: ``NAME_CHARS`` is a *rule* the model applies (which characters a name may
#: hold), not a constant IDA has.
SURFACE_EXPLAINED = {
    "IDB_PATH": "a knob of the model's own: the path the tests move the session "
                "to (`tests/harness.py`)",
    "NAME_CHARS": "a rule of the model's own: the characters it allows in a name",
}


#: the container writes a record of the model is made of: ``NAME.append(...)``,
#: ``NAME[key] = ...``, ``NAME += 1``
CONTAINER_WRITE = (r"(?:\.(?:append|extend|update|clear|pop|remove|add|discard"
                   r"|setdefault|insert)\b|\[[^\]]*\]\s*=[^=]|\+=|-=)")


def _qualified_write(name, text):
    """``True`` when ``text`` writes ``name`` *through* something's name.

    A mock module writes its records bare -- ``JUMPED.append(...)`` -- because
    the file *is* the module.  The same text in a test is a local variable, so
    there the write has to say what it is writing: ``ida_kernwin.MENUS.append``,
    ``chooser.CURRENT[key] = ...``, ``setattr(idc, "REFUSED_MEMBERS", ...)``.
    """
    if re.search(r"\bsetattr\([^,]+,\s*[\"']" + re.escape(name) + r"[\"']", text):
        return True
    return re.search(r"\b[A-Za-z_]\w*\s*\.\s*" + re.escape(name) + r"\s*"
                     + CONTAINER_WRITE, text) is not None


def _written_names():
    """``name -> [file]`` for the names something *writes to*, not only reads.

    A name IDA has is a value; a name the model keeps for its own bookkeeping is
    written to -- appended to, updated, counted up.  The file is part of the
    answer, so the report can point at the write.  The evidence holds only those
    *container* writes: a bare ``NAME =`` is what every constant's own definition
    looks like, and ``module.NAME = f`` is how a test swaps a function out --
    neither says the name is a record (round 186).

    A write counts from a mock file, which is a module of the model, or from
    anywhere if it is qualified (round 219): a test's ``MESSAGES.append(x)`` is
    a local list, and letting it stand for the model's ``MESSAGES`` would be the
    rule answering with the wrong evidence -- the same text in a test means a
    different thing than in the module.
    """
    patterns = (r"\b([A-Za-z_]\w*)\s*\.\s*(?:append|extend|update|clear|pop|"
                r"remove|add|discard|setdefault|insert)\b",
                r"\b([A-Za-z_]\w*)\s*\[[^\]]*\]\s*=[^=]",
                r"\b([A-Za-z_]\w*)\s*(?:\+=|-=|\|=)",
                r"setattr\([^,]+,\s*[\"']([A-Za-z_]\w*)[\"']")
    mocks = set(mock_sources())
    written = {}
    for path in glob.glob(os.path.join(REPO, "tests", "**", "*.py"), recursive=True) \
            + mock_sources():
        text = read_text(path)
        here = path in mocks
        for pattern in patterns:
            for name in re.findall(pattern, text):
                if not here and not _qualified_write(name, text):
                    continue
                written.setdefault(name, set()).add(os.path.relpath(path, REPO))
    return {name: sorted(files) for name, files in written.items()}


#: What a name of the model is, when the SDK does not have it.  The order the
#: rules are tried in is the order of this tuple.
SURFACE_RULES = (
    ("private", "the model's own, spelled with the leading underscore its "
                "copies of IDA's names do not use"),
    ("double", "the double's own machinery, named ``MOCK_`` so it cannot be "
               "taken for IDA's"),
    ("module", "a module of the model, not a module of IDA"),
    ("database", "a member of the model's own database, not a name IDA has"),
    ("written", "a record the model keeps, written at"),
)


def surface_rule(name, site, written):
    """``(rule, why)`` for a model-only name, or ``(None, None)`` for a defect."""
    if name in SURFACE_EXPLAINED:
        return "table", SURFACE_EXPLAINED[name]
    module = (site or ("", ""))[0]
    if name.startswith("_"):
        return "private", SURFACE_RULES[0][1]
    if name.startswith("MOCK_"):
        return "double", SURFACE_RULES[1][1]
    if site and module == name and not (site[1] or ""):
        return "module", SURFACE_RULES[2][1]
    if module in ("image", "structstore"):
        return "database", SURFACE_RULES[3][1]
    if name in written:
        return "written", "%s `%s`" % (SURFACE_RULES[4][1],
                                       "`, `".join(written[name][:2]))
    return None, None


#: A header comment mentions a name without declaring it, and a comment is
#: exactly where a *near* miss of a real name is written down ("same as
#: get_32bit"): a name the model invents was "in the SDK" if any comment said
#: it.  The search reads the code, not the prose around it.
COMMENT_BLOCK = re.compile(r"/\*.*?\*/", re.S)
COMMENT_LINE = re.compile(r"//[^\n]*")


def without_comments(text):
    """``text`` with its C comments removed, so a mention is not a definition."""
    return COMMENT_LINE.sub(" ", COMMENT_BLOCK.sub(" ", text))


def check_surface(sdk, verbose=False, strict=True, collect=None):
    """Every name the model exposes, against the SDK's own names.

    A mock name the SDK does not have is either the model's own (its records,
    its database, a private helper) or a defect -- a name the plugin will look
    for on a real IDA and not find.  The check used to print all of them on one
    line and return 0, so the list that explained nothing looked like the list
    that explained everything, and it grew from 84 to 90 names over rounds 137
    to 154 with no gate noticing (round 186).
    """
    exported = sdk.brief()
    header_text = without_comments(
        "\n".join("\n".join(sdk.lines(p) or []) for p in sdk.headers()))
    python_text = ""
    for base, _dirs, files in os.walk(os.path.join(sdk.idapython)):
        for filename in files:
            if filename.endswith(".py"):
                python_text += read_text(os.path.join(base, filename))
    sites = _mock_name_sites()
    written = _written_names()
    missing = []
    for name in sorted(sites):
        if name in exported or re.search(r"\b" + re.escape(name) + r"\b", header_text) \
                or re.search(r"\b" + re.escape(name) + r"\b", python_text):
            continue
        missing.append(name)
    reasons = {name: surface_rule(name, sites[name], written) for name in missing}
    unaccounted = [name for name in missing if reasons[name][0] is None]
    # a name the table explains but the SDK has now is a stale answer
    stale = sorted(name for name in SURFACE_EXPLAINED if name not in set(missing)) \
        if strict else []
    if collect is not None:
        collect["missing"] = [(name, sites[name], reasons[name]) for name in missing]
    tally = collections.Counter(reasons[name][0] for name in missing)
    print("surface: %d names the model exposes, %d of them not in the SDK, %d of "
          "them unexplained (%s)"
          % (len(sites), len(missing), len(unaccounted),
             ", ".join("%d %s" % (tally[rule], rule)
                       for rule, _why in SURFACE_RULES + (("table", ""),)
                       if tally[rule]) or "none to explain"))
    for name in missing if verbose else unaccounted:
        rule, why = reasons[name]
        module, owner = sites[name]
        print("  %-24s %s%s %s" % (name, module + ".py" if module else "?",
                                   ("." + owner.rstrip(".")) if owner else "",
                                   why if rule else "NOT ACCOUNTED FOR"))
    for name in stale:
        print("  %-24s the table explains it, but the SDK has it now" % name)
    return 1 if unaccounted or stale else 0


# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------
#: A typed cast of a number, which the headers write and the reader could not
#: evaluate: ``ea_t(-1)`` (pro.h:523) and ``uval_t(-1)`` (dirtree.hpp:52), in
#: either spelling -- ``ea_t(-1)`` and ``(ea_t)(-1)``.
CAST = re.compile(r"\b([A-Za-z_][A-Za-z_0-9]*_t)\s*\(")
PARENTHESISED_CAST = re.compile(r"\(\s*[A-Za-z_][A-Za-z_0-9]*_t\s*\)\s*\(")
MASK64 = "18446744073709551615"


def _closing_paren(text, opening):
    """The index of the ``)`` that closes the ``(`` at ``opening``, or ``None``."""
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _evaluate_casts(expr):
    """``ea_t(-1)`` is the 64-bit image of ``-1``: a cast is the number.

    The type is dropped and the value wrapped to 64 bits, which is what the
    model's ``ea_t(-1)`` is (``0xffffffffffffffff``) and what an unsigned C cast
    does; ``(ea_t)(-1)`` is the same cast, and the loop peels a nested one
    (``ea_t(uval_t(-1))``).  Round 218: with the cast unread, ``BADADDR`` and
    ``BADIDX`` were two of the eight names "no header writes", and the header
    does write both.
    """
    for _ in range(5):
        match = CAST.search(expr) or PARENTHESISED_CAST.search(expr)
        if match is None:
            break
        opening = expr.index("(", match.end() - 1)
        closing = _closing_paren(expr, opening)
        if closing is None:
            break
        expr = (expr[:match.start()]
                + "((%s) & %s)" % (expr[opening + 1:closing], MASK64)
                + expr[closing + 1:])
    return expr


def _eval(expr, known):
    """Evaluate a C/Python integer expression over already-known names."""
    expr = re.sub(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b", r"\1", expr.strip())
    expr = re.sub(r"0[xX][0-9a-fA-F]+", lambda m: str(int(m.group(0), 16)), expr)
    # the .py layer re-states a number as ``_ida_kernwin.NAME``: drop the prefix
    expr = re.sub(r"\b_ida_[a-z_0-9]+\.", "", expr)
    expr = _evaluate_casts(expr)
    expr = expr.rstrip(",").strip()
    if not expr or not re.fullmatch(r"[0-9a-fA-FxX()|&~<>+\-*/% \tA-Za-z_]+", expr):
        return None
    names = set(re.findall(r"[A-Za-z_][A-Za-z_0-9]*", expr))
    if not names <= set(known):
        return None
    try:
        return int(eval(expr, {"__builtins__": {}}, dict(known)))  # noqa: S307 - numbers only
    except Exception:
        return None


def _mock_constants():
    """{name: (value, file:line)} of the integer constants the model defines."""
    values = {}
    for path in mock_sources():
        tree = ast.parse(read_text(path))
        known = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isupper():
                    if not isinstance(node.value, ast.Constant) or \
                            not isinstance(node.value.value, int):
                        continue
                    known[target.id] = node.value.value
                    values.setdefault(target.id, (node.value.value,
                                                  "%s:%d" % (os.path.basename(path),
                                                             node.lineno)))
        # a second pass for the aliases (CH_HAS_DIRTREE = OBSOLETE_CH_HAS_DIRTREE)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if not (isinstance(target, ast.Name) and target.id.isupper()):
                    continue
                if target.id in known:
                    continue
                value = _int_value(node.value, known)
                if value is not None:
                    known[target.id] = value
                    values.setdefault(target.id, (value, "%s:%d"
                                                  % (os.path.basename(path), node.lineno)))
    return values


#: what a value that is not an integer is, for the line the check prints
VALUE_KINDS = ((ast.Tuple, "a tuple"), (ast.List, "a list"), (ast.Dict, "a dict"),
               (ast.Set, "a set"), (ast.Call, "a call"), (ast.JoinedStr, "a string"))


def _value_kind(node):
    """What kind of value this is, in a few words a reader of the check knows."""
    if isinstance(node, ast.Constant):
        return "a string" if isinstance(node.value, str) else repr(node.value)
    for cls, kind in VALUE_KINDS:
        if isinstance(node, cls):
            return kind
    if isinstance(node, ast.Name):
        return "a name"
    return "an expression"


def _mock_other_constants(integers):
    """{name: (kind, file:line)} of the uppercase names that are not integers.

    The model has two kinds of uppercase name: the numbers it copies from a
    header, and the records its tests read (``MESSAGES``, ``CHOSERS``,
    ``NAME_CHARS``).  Only the first kind can be compared with a number, and
    until round 164 the second kind was skipped in silence -- which is how
    ``Choose.NOTHING_CHANGED = (0,)`` sat in the model while the SDK says ``0``:
    a tuple is not an integer, so nothing compared it and nothing said so.  The
    names here are the ones the check has no number for; when the SDK *does*
    give a number under one of them, that is a disagreement (round 164).
    """
    values = {}
    for path in mock_sources():
        tree = ast.parse(read_text(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if not (isinstance(target, ast.Name) and target.id.isupper()):
                    continue
                if target.id in integers or target.id in values:
                    continue
                values[target.id] = (_value_kind(node.value),
                                     "%s:%d" % (os.path.basename(path), node.lineno))
    return values


def _int_value(node, known):
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.Name):
        return known.get(node.id)
    if isinstance(node, ast.UnaryOp):
        value = _int_value(node.operand, known)
        if value is None:
            return None
        if isinstance(node.op, ast.USub):
            return -value
        if isinstance(node.op, ast.Invert):
            return ~value
        return None
    if isinstance(node, ast.BinOp):
        left, right = _int_value(node.left, known), _int_value(node.right, known)
        if left is None or right is None:
            return None
        for cls, op in ((ast.BitOr, lambda a, b: a | b), (ast.BitAnd, lambda a, b: a & b),
                        (ast.LShift, lambda a, b: a << b), (ast.RShift, lambda a, b: a >> b),
                        (ast.Add, lambda a, b: a + b), (ast.Sub, lambda a, b: a - b)):
            if isinstance(node.op, cls):
                return op(left, right)
    return None


DEFINE = re.compile(r"^\s*#define\s+([A-Za-z_][A-Za-z_0-9]*)\s+(.+?)\s*(?://.*)?$")
ASSIGN = re.compile(r"(?:^|\s)([A-Za-z_][A-Za-z_0-9]*)\s*=\s*([^,;}{]+?)\s*(?=[,;])")
ENUM_OPEN = re.compile(r"^\s*(?:typedef\s+)?enum\b[^;]*$")
MEMBER = re.compile(r"^\s*([A-Za-z_][A-Za-z_0-9]*)\s*(?:=\s*([^,}]+?))?\s*(?:,|$)")


def _header_constants(sdk):
    """Every integer the headers define: #define, enum blocks, const blocks.

    The Python layer (``pywraps/py_*.py|hpp``) is read too, because some of the
    numbers a plugin sees only exist there (``FF_0OFF``, ``PLUGIN_MULTI``).
    """
    raw = {}
    enums = []
    files = sdk.headers() + sorted(glob.glob(os.path.join(sdk.idapython, "pywraps", "py_*.py"))) \
        + sorted(glob.glob(os.path.join(sdk.idapython, "pywraps", "py_*.hpp")))
    for path in files:
        in_enum = False
        members = []
        for line in sdk.lines(path) or []:
            if ENUM_OPEN.match(line):
                in_enum = "}" not in line
                members = []
                continue
            if in_enum:
                if line.strip().startswith("}"):
                    in_enum = False
                    enums.append(members)
                    continue
                member = MEMBER.match(line)
                if member:
                    members.append((member.group(1), member.group(2)))
                continue
            match = DEFINE.match(line) or ASSIGN.search(line)
            if match:
                # a name can be defined more than once (the .py layer re-states
                # a number with an ``_ida_kernwin.`` prefix); keep them all
                raw.setdefault(match.group(1), []).append(match.group(2))
    values = {}
    changed = True
    while changed:
        changed = False
        for members in enums:
            previous = 0
            for name, expr in members:
                if expr is not None:
                    value = _eval(expr, values)
                    if value is None:
                        previous = None
                        continue
                elif previous is None:
                    continue
                else:
                    value = previous
                if name not in values:
                    values[name] = value
                    changed = True
                previous = value + 1
        for name, exprs in raw.items():
            if name in values:
                continue
            for expr in exprs:
                value = _eval(expr, values)
                if value is not None:
                    values[name] = value
                    changed = True
                    break
    return values


#: The model's uppercase names that no header gives a number to, and why each is
#: allowed to be there.  All six are the model's own switch values, which IDA
#: never had -- ``BADADDR`` and ``BADIDX`` were the other two until round 218,
#: when ``_evaluate_casts()`` learned that ``ea_t(-1)`` (pro.h:523) is a number
#: and both agreed with the model.  Without this table an unresolvable name was
#: only *printed*: a misspelled IDA constant (``KIND_COD``) is unresolvable in
#: exactly the way the model's own names are, so the check that "every uppercase
#: name is accounted for" passed with a typo in it -- while the list that
#: explained nothing looked the same as the list that explained everything
#: (round 185).
UNRESOLVED = {
    "KIND_CODE": "the model's own item kind (image.py), not IDA's",
    "KIND_DATA": "the model's own item kind (image.py), not IDA's",
    "KIND_STRUCT": "the model's own item kind (image.py), not IDA's",
    "KIND_UNKNOWN": "the model's own item kind (image.py), not IDA's",
    "MOCK_EXECUTE_RESULT": "the model's own knob: what Form.Execute() answers",
    "WAIT_CALLS": "the model's own counter: how often the analysis wait was asked",
}


def check_constants(sdk, verbose=False, strict=True, collect=None):
    """The model's numbers against the headers', and its non-numbers listed.

    A name that is not a number cannot be compared with one -- but it can be
    *found*, and a name the SDK gives a number to that the model gives a tuple
    to is a defect (round 163 fixed one by hand: ``Choose.NOTHING_CHANGED`` was
    ``(0,)``).  So every uppercase name of the model is accounted for: as a
    number that agrees, as a number that disagrees, as a number this SDK does
    not have, or as a value that is not a number -- and if the SDK has a number
    under that name, the last kind is a disagreement too (§4.100).
    """
    mock = _mock_constants()
    other = _mock_other_constants(mock)
    header = _header_constants(sdk)
    agree, aliased, disagree, unknown = 0, 0, [], []
    for name, (value, where) in sorted(mock.items()):
        key = name
        if key not in header and ("OBSOLETE_" + name) in header:
            # the model keeps the historical alias (CH_HAS_DIRTREE); the 9.5
            # name is OBSOLETE_CH_HAS_DIRTREE.  Compare against that value.
            key = "OBSOLETE_" + name
            aliased += 1
        if key not in header:
            unknown.append((name, where))
            continue
        if header[key] == value:
            agree += 1
        else:
            disagree.append((name, where, value, header[key]))
    # a name the model does not give a number to, but the SDK does
    typed = []
    for name, (kind, where) in sorted(other.items()):
        key = name
        if key not in header and ("OBSOLETE_" + name) in header:
            key = "OBSOLETE_" + name
        if key in header:
            typed.append((name, where, kind, header[key]))
    if collect is not None:
        collect["unknown"] = [(name, where, UNRESOLVED.get(name, "NOT ACCOUNTED FOR"))
                              for name, where in unknown]
    names = {name for name, _where in unknown}
    unaccounted = sorted(name for name, _where in unknown if name not in UNRESOLVED)
    # a name the table explains but no header lacks any more is a stale answer
    stale = sorted(name for name in UNRESOLVED if name not in names) if strict else []
    print("constants: %d names in the model, %d integers compared (%d through "
          "their OBSOLETE_* original), %d agree, %d disagree, %d not found in a "
          "header, %d of them unexplained; %d are not numbers, %d of them where "
          "the SDK has one"
          % (len(mock) + len(other), len(mock), aliased, agree, len(disagree),
             len(unknown), len(unaccounted), len(other), len(typed)))
    for name, where in unknown:
        print("  %-24s %s %s" % (name, where,
                                 UNRESOLVED.get(name, "NOT ACCOUNTED FOR")))
    for name in stale:
        print("  %-24s the table explains it, but no header lacks it now" % name)
    for name, where, ours, theirs in disagree:
        print("  %-24s %s model %#x, header %#x" % (name, where, ours, theirs))
    for name, where, kind, theirs in typed:
        print("  %-24s %s model is %s, header %#x" % (name, where, kind, theirs))
    return 1 if disagree or typed or unaccounted or stale else 0


# --------------------------------------------------------------------------
# coverage of the audit
# --------------------------------------------------------------------------
#: The plugin's own module; `ida_compat.*` calls are not IDAPython calls.
OWN_MODULE = "ida_compat"


#: The calls whose answer is thrown away on purpose, and why.
#:
#: The rule the documentation states -- "an answer nothing reads is an answer
#: that cannot be checked" -- was prose until round 203: a call of a function
#: whose header documents what it returns, written as a statement, is a doubt,
#: and the list that settles it did not exist.  Each entry below is a *reason*,
#: not an exemption: the answer is either not an answer at all (``msg()``
#: returns the number of bytes it printed) or it is read back another way
#: (``add_func()``'s effect, asked for with ``get_func_start()``).
#:
#: A key that is here and no longer discarded fails the check, so a call that
#: starts reading its answer takes its entry with it.
UNREAD = {
    "ida_funcs.add_func":
        "the effect is the answer: both callers ask get_func_start() for the "
        "address the function now starts at, and say a sentence when it is "
        "still BADADDR (method_classifier's tree walk, pci_port's writer)",
    "ida_kernwin.attach_action_to_toolbar":
        "a colour, a toolbar: the plugin works without it (item 47 in this "
        "document), and a reload's second answer is False for a reason that is "
        "not a failure",
    "ida_kernwin.create_toolbar":
        "same toolbar, same rule: the answer is cosmetic and its refusal is "
        "what the reload produces anyway",
    "ida_kernwin.detach_action_from_menu":
        "the teardown of the unregister path: the entry is gone either way, "
        "and the plugin is on its way out",
    "ida_kernwin.msg":
        "not an answer: the header documents the number of bytes it wrote, and "
        "the plugin writes text with it",
    "ida_kernwin.unregister_action":
        "the teardown of a reload: unregistering a name IDA does not hold "
        "answers False and there is nothing to do about it",
    "ida_kernwin.unregister_timer":
        "the same teardown: the timer is stopped and the registry entry dropped "
        "whatever IDA answers about a timer that has already fired",
}

#: what a documented return value means when it is not a value at all
VOID_RETURNS = ("void", "nothing", "none")


#: Where the package's own modules live, so the walk can ask what they return.
PACKAGE_DIR = os.path.join(REPO, "pyclassinformer")

#: The package's own modules, by the alias each file imports them under.
PACKAGE_IMPORT = re.compile(r"^\s*import pyclassinformer\.(\w+) as (\w+)$", re.M)


def package_aliases(path):
    """``alias -> module`` for the ``import pyclassinformer.x as alias`` lines.

    The package's own answers are not IDA's, but the same rule applies to them:
    a function that returns a value and a call that drops it is a question
    nobody asked.  The alias is what the call site writes, so it is what the
    walk has to read.
    """
    aliases = {}
    for module, alias in PACKAGE_IMPORT.findall(read_text(path)):
        aliases[alias] = module
    return aliases


def returns_a_value(source, module, func):
    """Does ``module.func`` answer anything?  ``True``, ``False`` or ``None``.

    ``None`` when the function is not in the module at all, which is how a name
    that another module re-exports is left alone instead of guessed at.  A
    ``return`` with no value is not an answer, and neither is a function without
    one: ``reset_cache()`` and ``unregister_menu_action()`` are told they answer
    nothing, and a call of them that is a statement is not a discard.
    """
    path = os.path.join(PACKAGE_DIR, module + ".py")
    if not os.path.exists(path):
        return None
    for node in ast.walk(ast.parse(read_text(path))):
        if isinstance(node, ast.FunctionDef) and node.name == func:
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Return) or sub.value is None:
                    continue
                # ``return None`` answers nothing, in so many words
                if isinstance(sub.value, ast.Constant) and sub.value.value is None:
                    continue
                return True
            return False
    return None


#: The answers of the package's own calls that are thrown away, and why.  The
#: rule is `UNREAD`'s: a value nobody reads is a value nobody checks.
UNREAD_LOCAL = {
    "ida_compat.apply_struct":
        "the answer is written down where it matters: a call that fails leaves "
        "the bytes untyped and `_UNTYPED` keeps what each of the three calls "
        "said, so `run()` prints the one line (round 102)",
    "ida_compat.apply_member_types":
        "cosmetic, and its docstring says so: every offset is computed in "
        "Python, so no name, offset or report depends on the answer (round 195)",
    "dirtree_utils.ensure_dir":
        "the folder is made for its side effect at this one site; the callers "
        "that go on to fill it keep the path the helper answers",
    "pci_chooser.show_pci_chooser_t":
        "the window keeps its own reference -- `CURRENT[\"chooser\"]`, because "
        "IDA may garbage-collect a chooser nobody holds -- so the return is for "
        "a caller that wants to talk to the window",
    "pci_config.remember_export":
        "a convenience for the next dialog: the export itself has happened and "
        "already said where the file went, and a record that cannot be written "
        "says so once",
    "pci_report.export":
        "the sentence is inside: `export()` prints where the report went, or "
        "why it did not, and answers the path for a caller that wants it",
    "pci_config.save":
        "the answer is a path for a caller that wants it; a file that cannot be "
        "written prints its own warning and the run goes on",
    "pyclassinformer.run_pci":
        "the return is for compatibility (the Method Classifier tree); the run "
        "says everything it did in the Output window, and a script asks "
        "`pci_report.last_result()` instead",
    "pci_report.export_last":
        "a menu action: the two `Nothing to export` sentences are printed "
        "inside it, and a successful export names its file there too",
}


#: The answers of the package's own *methods* that are thrown away, and why.
#:
#: The third shape of call: ``self.method()`` / ``cls.method()`` inside one of
#: the package's classes.  Resolved against the class the call sits in, so a Qt
#: method (``self.Refresh()``), a method of another class and a name that is not
#: defined in this file are none of this walk's business.
UNREAD_METHOD = {
    "mc_tree_t.add_item":
        "both answers are read inside it: a folder the cursor cannot enter and "
        "an entry that cannot be linked each print one line per answer and per "
        "database (round 138), and the row stays in the list either way",
    "pci_plugin_t.make_the_menu":
        "the answer is recorded and said inside: `_MENU_ANSWER` keeps the first "
        "answer of the session for the report, and a refused creation prints "
        "the line that says the entries have nowhere to go",
}


def answers_inside(node):
    """Does this ``def`` answer anything?  The rule of `returns_a_value`.

    ``return None`` answers nothing, and so does a function with no ``return``
    at all: the question is whether a caller *could* read something here.
    """
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Return) or sub.value is None:
            continue
        if isinstance(sub.value, ast.Constant) and sub.value.value is None:
            continue
        return True
    return False


def method_discards():
    """``(file, line, Class.method)`` for every dropped call of a method.

    Only a method the same class defines is resolved: ``self.Refresh()`` is
    `Choose`'s, ``self.hook()`` comes from another module's class, and neither
    can be answered from this file's own text.
    """
    dropped = []
    for path in plugin_sources():
        tree = ast.parse(read_text(path))
        for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
            methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
            for method in methods.values():
                for sub in ast.walk(method):
                    if not (isinstance(sub, ast.Expr)
                            and isinstance(sub.value, ast.Call)):
                        continue
                    func = sub.value.func
                    if not isinstance(func, ast.Attribute) \
                            or not isinstance(func.value, ast.Name):
                        continue
                    if func.value.id not in ("self", "cls") or func.attr not in methods:
                        continue
                    if answers_inside(methods[func.attr]):
                        dropped.append((os.path.basename(path), sub.value.lineno,
                                        cls.name + "." + func.attr))
    return dropped


def local_discards():
    """``(file, line, module, function)`` for every dropped call of the package.

    Only calls written as ``alias.name(...)`` count: a method of an object
    (``self.helper()``) is a different walk, and the aliases come from the
    file's own ``import`` lines, so a name that is not this package's cannot
    be mistaken for one.
    """
    dropped = []
    for path in plugin_sources():
        aliases = package_aliases(path)
        if not aliases:
            continue
        tree = ast.parse(read_text(path))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)):
                continue
            func = node.value.func
            if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
                continue
            module = aliases.get(func.value.id)
            if module is None:
                continue
            if returns_a_value(path, module, func.attr):
                dropped.append((os.path.basename(path), node.value.lineno,
                                module + "." + func.attr))
    return dropped


def documented_return(sdk, key):
    """What the SDK documents ``key`` to return: ``""`` when it says nothing.

    The header's ``\return`` line first (``funcs.hpp:1787`` for ``add_func()``),
    and the Python apidoc's ``:returns:`` line when the header documents
    nothing -- the two layers are the same promise in two spellings.
    """
    module, _, func = key.partition(".")
    path = header_path(sdk, module)
    blocks = []
    if path:
        lines = sdk.lines(path) or []
        for number, line in enumerate(lines):
            if "///" in line or not re.search(r"\b%s\s*\(" % re.escape(func), line):
                continue
            block, back = [], number - 1
            while back >= 0:
                text = lines[back].strip()
                if text.startswith("///"):
                    block.append(text[3:])
                elif text == "" and not block:
                    pass
                else:
                    break
                back -= 1
            if block:
                blocks.append(" ".join(reversed(block)))
    for block in blocks:
        found = re.search(r"\\return\s+(.+?)(?:\s*\\|$)", block)
        if found and found.group(1).strip():
            return found.group(1).strip()
    apidoc = os.path.join(sdk.idapython, "apidoc", module + ".py")
    if os.path.exists(apidoc):
        text = read_text(apidoc)
        for match in re.finditer(r"^def %s\s*\(" % re.escape(func), text, re.M):
            doc = re.search(r'"""(.*?)"""', text[match.start():], re.S)
            if not doc:
                continue
            found = re.search(r":returns?:\s*(.+)", doc.group(1))
            if found and found.group(1).strip():
                return found.group(1).strip()
    return ""


def discarded_calls():
    """Every ``ida_x.name(...)``/``idc.name(...)`` call whose value is dropped.

    A call is discarded when it is the whole of an expression statement: the
    answer is written nowhere, so the temporary is freed with it.  The position
    is the call's own -- line *and* column -- because one line can hold two
    calls and only the outer one is the statement.
    """
    dropped = set()
    for path in plugin_sources():
        tree = ast.parse(read_text(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                func = node.value.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
                        and (func.value.id.startswith("ida_") or func.value.id == "idc"):
                    dropped.add((os.path.basename(path), node.value.lineno,
                                 node.value.col_offset))
    return dropped


def check_answers(sdk, verbose=False):
    """The documented answers of the calls the plugin drops, and the reasons.

    ``calls`` asks whether the arguments fit; this asks whether the *answer* is
    read.  A call written as a statement is one of two things: a doubt (nobody
    can say what the plugin does when the answer is ``False``) or a decision
    somebody made -- and the question is asked of both halves of the call
    graph, round 203 for IDA's documented returns (``UNREAD``) and round 204
    for this package's own (``UNREAD_LOCAL``, where the source says whether the
    function returns a value at all, since there is no header to quote).  Each
    list is a reason per key, and the check holds the code to them in both
    directions: a discard with no entry fails, and an entry whose call has
    started reading its answer fails too.
    """
    modules = shipped_modules(sdk)
    dropped = discarded_calls()
    sites = call_sites()
    seen, problems, documented = {}, [], 0
    for name, lineno, key, node in sites:
        if (name, node.lineno, node.col_offset) not in dropped:
            continue
        if key.split(".")[0] not in modules:
            continue
        answer = documented_return(sdk, key)
        if not answer or answer.strip(".").lower() in VOID_RETURNS:
            continue
        documented += 1
        seen.setdefault(key, []).append((name, lineno))
        if key not in UNREAD:
            problems.append("%s:%d calls %s, which returns %r, and keeps nothing"
                            % (name, lineno, key, answer[:60]))
    for key in sorted(UNREAD):
        if key not in seen:
            problems.append("%s is in UNREAD and no call of it drops the answer "
                            "any more" % key)
    local = {}
    for name, lineno, key in local_discards():
        local.setdefault(key, []).append((name, lineno))
        if key not in UNREAD_LOCAL:
            problems.append("%s:%d calls %s, which returns a value, and keeps "
                            "nothing" % (name, lineno, key))
    for key in sorted(UNREAD_LOCAL):
        if key not in local:
            problems.append("%s is in UNREAD_LOCAL and no call of it drops the "
                            "answer any more" % key)
    methods = {}
    for name, lineno, key in method_discards():
        methods.setdefault(key, []).append((name, lineno))
        if key not in UNREAD_METHOD:
            problems.append("%s:%d calls %s, which returns a value, and keeps "
                            "nothing" % (name, lineno, key))
    for key in sorted(UNREAD_METHOD):
        if key not in methods:
            problems.append("%s is in UNREAD_METHOD and no call of it drops the "
                            "answer any more" % key)
    unexplained = [p for p in problems if "keeps nothing" in p]
    stale = [p for p in problems if "any more" in p]
    for problem in problems:
        print("  ! " + problem)
    if verbose:
        for key in sorted(seen):
            print("    %-38s %d call(s): %s" % (key, len(seen[key]),
                                                UNREAD.get(key, "NO REASON")))
        for key in sorted(local):
            print("    %-38s %d call(s): %s" % (key, len(local[key]),
                                                UNREAD_LOCAL.get(key, "NO REASON")))
        for key in sorted(methods):
            print("    %-38s %d call(s): %s" % (key, len(methods[key]),
                                                UNREAD_METHOD.get(key, "NO REASON")))
    keys = len(seen) + len(local) + len(methods)
    print("answers: %d dropped answers of IDA's over %d calls, %d of the "
          "package's own over %d functions and %d of its methods over %d; "
          "%d of the %d keys have a reason, %d do not; %d entries no longer "
          "apply"
          % (documented, len(seen), sum(len(v) for v in local.values()),
             len(local), sum(len(v) for v in methods.values()), len(methods),
             keys - len(unexplained), keys, len(unexplained), len(stale)))
    return 1 if problems else 0


# --------------------------------------------------------------------------
# the classes the plugin derives from IDA's
# --------------------------------------------------------------------------
#: a data member of a C++ class: ``int flags;``, ``size_t owner = 0;``.
#: Anchored on the line, and ``*`` is a separate pattern, because without the
#: anchor the backtracking splits the name in two: ``int version;`` came out as
#: a type ending one letter early and a name of one letter (round 206).
VALUE = (r"(?m)^[ \t]*(?:const[ \t]+)?[\w:]+(?:[ \t]+[\w:]+)*[ \t]+(\w+)"
         r"[ \t]*(?:=[^;]*)?;")
#: a data member that is a pointer: ``const char *comment;``
POINTER = (r"(?m)^[ \t]*(?:const[ \t]+)?[\w:]+(?:[ \t]+[\w:]+)*[ \t]*\*[ \t]*"
           r"(\w+)[ \t]*(?:=[^;]*)?;")
#: a method declared on one line: ``bool is_orderable() const {``
METHOD = (r"(?m)^[ \t]*(?:virtual[ \t]+)?(?:[\w:]+(?:[ \t]+[\w:]+)*)[ \t]*[*&]?"
          r"[ \t]+(\w+)[ \t]*\(")
#: a virtual: ``virtual int idaapi activate(action_activation_ctx_t *ctx)``
VIRTUAL = r"\bvirtual[ \t]+[^;{}()]*?\b(\w+)[ \t]*\("
#: a function-pointer member: ``plugmod_t *(idaapi *init)(void);``
CALLBACK = r"\([ \t]*\w+[ \t]*\*[ \t]*(\w+)[ \t]*\)"

#: ``(sdk, name)`` -> the body of the class the SDK declares under that name
_HEADER_CLASSES = {}


def _base_aliases(tree):
    """``{local name: (module, name)}`` for a module's ``ida_x.Name`` aliases.

    ``pci_plugmod_t(g_obj)`` is a subclass of ``ida_idaapi.plugmod_t`` through
    ``g_obj``, which the plugin assigns twice -- the class in the ``try`` is the
    one that counts, so the first assignment wins (round 206).
    """
    aliases = {}
    for node in ast.walk(tree):
        value = node.value if isinstance(node, ast.Assign) else None
        if not isinstance(value, ast.Attribute):
            continue
        if not isinstance(value.value, ast.Name) or \
                not value.value.id.startswith("ida_"):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                aliases.setdefault(target.id, (value.value.id, value.attr))
    return aliases


def _ida_base(base, aliases):
    """``(module, name)`` when a base class is one of IDA's, else ``None``."""
    if isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name) \
            and base.value.id.startswith("ida_"):
        return (base.value.id, base.attr)
    if isinstance(base, ast.Name) and base.id in aliases:
        return aliases[base.id]
    return None


def derived_classes(sources=None):
    """``[(file, class, module, base, node)]``: the plugin's own IDA classes.

    Ten checks looked at what the plugin *calls*.  The other half of the
    interface is the one IDA calls *into*: ``mc_tree_t(Choose)``,
    ``pci_plugin_t(plugin_t)`` and the rest.  A method there that the SDK's
    class does not have is not an import error -- it is a method nothing ever
    calls and a callback that never runs -- so until round 206 no test and no
    check said anything about it.
    """
    found = []
    for path in sources if sources is not None else plugin_sources():
        tree = ast.parse(read_text(path))
        aliases = _base_aliases(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for base in node.bases:
                pair = _ida_base(base, aliases)
                if pair is not None:
                    found.append((os.path.basename(path), node.name, pair[0],
                                  pair[1], node))
                    break
    return found


def header_class_at(sdk, name):
    """``(file, line, body)``: where and what the SDK declares as ``name``.

    Searched by *name* and not by module: ``plugmod_t`` is declared in
    ``idp.hpp`` while the Python module that exposes it is ``ida_idaapi``.  A
    forward declaration (``class plugin_t;``, ``ida.hpp:14``) has no body and is
    skipped -- reading one would take the rest of the header for members.  The
    comment after one does not make it a declaration: ``class tinfo_t;
    // type info object`` (typeinf.hpp:109) was read as a class whose body ran
    to the next ``};``, which is why ``tinfo_t`` had 53 methods and no
    ``get_size()`` until round 217.

    The body ends where the braces balance, not at the first ``^};``: a class
    with a nested one (``tinfo_t`` has ``type_attr_t``) or with an inline body
    whose closing brace starts a line was cut short -- 53 members instead of
    the 325 the header declares, and ``pure_virtuals()`` read the same stump.
    """
    key = (sdk, name)
    if key in _HEADER_CLASSES:
        return _HEADER_CLASSES[key]
    place = None
    for path in sdk.headers():
        text = "\n".join(sdk.lines(path) or [])
        start = 0
        while True:
            match = re.search(r"(?m)^(?:struct|class)[ \t]+(?:\w+[ \t]+)?%s\b[^\n]*"
                              % re.escape(name), text[start:])
            if match is None:
                break
            after = start + match.end()
            statement = match.group(0).split("//", 1)[0].rstrip()
            if statement.endswith(";"):
                start = after
                continue
            opening = text.find("{", after)
            semi = text.find(";", after)
            if opening < 0 or (0 <= semi < opening):
                start = after
                continue
            depth, closing = 0, None
            for brace in re.finditer(r"[{}]", text[opening:]):
                if brace.group(0) == "{":
                    depth += 1
                else:
                    depth -= 1
                    if depth == 0:
                        closing = opening + brace.start()
                        break
            if closing is None:
                break
            line = text.count("\n", 0, after) + 1
            place = (os.path.basename(path), line, text[opening + 1:closing])
            break
        if place is not None:
            break
    _HEADER_CLASSES[key] = place
    return place


def header_class(sdk, name):
    """The body of the C++ class, or ``None``: ``header_class_at()`` minus where."""
    place = header_class_at(sdk, name)
    return place[2] if place is not None else None


def header_members(sdk, name):
    """The names the C++ class declares: methods, virtuals and data members.

    The Python export list is the authority for what a *class* has
    (``ida_kernwin.Choose.OnGetLine``), but it does not spell out the C++
    classes that are handed to Python as opaque types: ``ida_idaapi.plugmod_t``
    has no member there at all, and ``plugin_t`` has ``run`` and ``term`` and
    not ``init``.  The header does, so the two are read together (round 206).
    """
    body = header_class(sdk, name)
    if body is None:
        return set()
    body = re.sub(r"//[^\n]*", "", body)
    names = set()
    for pattern in (VIRTUAL, CALLBACK, METHOD, VALUE, POINTER):
        names.update(m.group(1) for m in re.finditer(pattern, body))
    return names


def pure_virtuals(sdk, name):
    """The C++ class's pure virtuals: the methods a subclass has to define.

    A Python subclass that leaves one out inherits the base's, which nothing
    implements, so the call fails at the moment IDA makes it -- the one shape of
    mistake that a name check has to treat as an error and not as a curiosity
    (round 206).
    """
    body = header_class(sdk, name)
    if body is None:
        return set()
    body = re.sub(r"//[^\n]*", "", body)
    return {m.group(1) for m in re.finditer(
        r"\bvirtual[ \t]+[^;{}]*?\b(\w+)[ \t]*\([^;{}]*\)[ \t]*(?:const[ \t]*)?="
        r"[ \t]*0[ \t]*;", body)}


def sdk_class_members(sdk, module, name):
    """Every name the SDK's class has: the export list's, plus the header's."""
    prefix = module + "." + name + "."
    members = {entry[len(prefix):] for entry in sdk.brief()
               if entry.startswith(prefix) and "." not in entry[len(prefix):]}
    members |= header_members(sdk, name)
    return members


def package_mentions(sources=None):
    """``{name: how often the package names it other than as a definition}``.

    A name is counted when it is read (``self.get_hierarychy``) or reached as an
    attribute (``pci_form_t.show``); the ``def`` itself is not a mention.  The
    rule is blunt on purpose -- it cannot tell one class's method from another
    name of the same spelling -- and it is only used to tell an own method that
    something calls from one that nothing does (round 206).
    """
    counts = {}
    for path in sources if sources is not None else plugin_sources():
        tree = ast.parse(read_text(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                counts[node.attr] = counts.get(node.attr, 0) + 1
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                counts[node.id] = counts.get(node.id, 0) + 1
    return counts


#: The C++ keywords a scan of a class body must not take for a method name:
#: ``if (x)`` inside an inline body reads exactly like a declaration otherwise.
NOT_A_METHOD = frozenset((
    "if", "for", "while", "switch", "return", "sizeof", "CASSERT", "qnotused",
    "catch", "defined", "static_cast", "reinterpret_cast", "const_cast",
))


def paren_text(text, index):
    """The balanced ``( ... )`` that starts at ``index``, or ``None``."""
    if index >= len(text) or text[index] != "(":
        return None
    depth, quote = 0, None
    for position in range(index, len(text)):
        char = text[position]
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[index:position + 1]
    return None


def class_declarations(sdk, name):
    """``{method: [(parameters, required, vararg, line)]}`` from the C++ class.

    The second of the three shapes a callback can be compared with: a class the
    export list does not spell out and no ``apidoc`` documents -- ``dirspec_t``,
    ``plugmod_t``, ``plugin_t`` -- is declared in a header and nowhere else, and
    ``header_class_at()`` has just read that declaration out (round 207).
    """
    place = header_class_at(sdk, name)
    if place is None:
        return {}
    _file, first, body = place
    body = re.sub(r"//[^\n]*", "", body)
    found = {}
    #: the data members: an initializer-list entry reads like a method
    #: (`dirspec_t(...) : dsf_flags(f), id(nm)`), and only methods are asked for
    fields = set()
    for pattern in (VALUE, POINTER):
        fields.update(match.group(1) for match in re.finditer(pattern, body))
    for match in re.finditer(r"\b(\w+)[ \t]*\(", body):
        method = match.group(1)
        if method in NOT_A_METHOD or method == name or method in fields:
            continue
        shape = declaration_shape(paren_text(body, match.end() - 1))
        if shape is None:
            continue
        line = first + body.count("\n", 0, match.start())
        if shape not in [seen[:3] for seen in found.get(method, [])]:
            found.setdefault(method, []).append(shape + (line,))
    #: a function-pointer member names its call in the *first* parenthesis
    #: (`plugmod_t *(idaapi *init)(void)`) and its parameters in the second
    for match in re.finditer(CALLBACK, body):
        method = match.group(1)
        opening = body.find("(", match.end())
        if opening < 0:
            continue
        shape = declaration_shape(paren_text(body, opening))
        if shape is None:
            continue
        line = first + body.count("\n", 0, match.start())
        if shape not in [seen[:3] for seen in found.get(method, [])]:
            found.setdefault(method, []).append(shape + (line,))
    return found


#: ``(sdk, base)`` -> the shapes the SDK's own examples give the base's callbacks
_EXAMPLE_SHAPES = {}


def example_shapes(sdk, base):
    """``({method: [(parameters, required)]}, [(file, line)])``: the examples' shapes.

    The third source, and the weakest: ``UI_Hooks`` is generated by SWIG from a
    class the SDK does not ship a declaration of, so the only statement of what
    ``ready_to_run`` takes is the official example that implements it
    (``examples/ui/uihooks/log_misc_events.py:135``).  Read for every class an
    example derives from an IDA class, so nothing here has to be written down
    by hand and a new example is read the day it lands (round 207).
    """
    key = (sdk, base)
    if key in _EXAMPLE_SHAPES:
        return _EXAMPLE_SHAPES[key]
    shapes, unread = {}, []
    pattern = os.path.join(sdk.idapython, "examples", "**", "*.py")
    for path in sorted(glob.glob(pattern, recursive=True)):
        text = TEMPLATE.sub(" ", read_text(path))
        try:
            tree = ast.parse(text)
        except SyntaxError as problem:
            unread.append((os.path.relpath(path, sdk.idapython).replace(os.sep, "/"),
                           problem.lineno))
            continue
        aliases = _base_aliases(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            if not any((_ida_base(item, aliases) or (None, None))[1] == base
                       for item in node.bases):
                continue
            for sub in node.body:
                if not isinstance(sub, ast.FunctionDef):
                    continue
                names, required, _vararg = _signature(sub)
                shape = (len(names), required)
                shapes.setdefault(sub.name, [])
                if shape not in shapes[sub.name]:
                    shapes[sub.name].append(shape)
    _EXAMPLE_SHAPES[key] = (shapes, unread)
    return _EXAMPLE_SHAPES[key]


def callback_shape(sdk, signatures, base, method):
    """``(shape, source, detail)`` for a callback, or ``(None, None, None)``.

    Three sources, strongest first, and the order matters: a Python stub is what
    the binding offers, the C++ declaration is what the class says, and an
    example is what somebody wrote once.  A name that two documented classes give
    different shapes to is not compared at all -- guessing which one IDA means is
    how a name check starts lying (round 207).
    """
    candidates = {}
    for key, signature in signatures.items():
        if key.endswith("." + base + "." + method):
            candidates.setdefault((len(signature[0]), signature[1]), []).append(key)
    if len(candidates) == 1:
        (parameters, required), keys = next(iter(candidates.items()))
        return ((parameters, required), "python", sorted(keys)[0])
    if len(candidates) > 1:
        return (None, "ambiguous", ", ".join(sorted(
            key for keys in candidates.values() for key in keys)))
    declarations = class_declarations(sdk, base).get(method)
    if declarations:
        shapes = {(parameters, required)
                  for parameters, required, _vararg, _line in declarations}
        if len(shapes) == 1:
            parameters, required = next(iter(shapes))
            return ((parameters, required), "header",
                    "%s:%d" % (header_class_at(sdk, base)[0],
                               declarations[0][3]))
        return (None, "ambiguous", "; ".join(
            "%d:%d of %d at line %d" % (declaration[1], declaration[1],
                                        declaration[0], declaration[3])
            for declaration in declarations))
    shapes, _unread = example_shapes(sdk, base)
    if method in shapes:
        distinct = set(shapes[method])
        if len(distinct) == 1:
            parameters, required = next(iter(distinct))
            return ((parameters, required), "example", "the SDK's examples")
        return (None, "ambiguous", "the examples disagree: %s" % sorted(distinct))
    return (None, None, None)


def shape_verdict(parameters, required, sdk_parameters, sdk_required):
    """How a callback's signature sits next to the declared one.

    The dangerous directions are the *opposite* of the ones `signatures` looks
    for, and that is the point of asking here.  A model *function* that requires
    fewer arguments than the SDK's accepts a call IDA refuses, which is why
    `signatures` fails on it; a *callback* is called by IDA, so a callback that
    requires **more** than the declaration hands it (``stricter``) is a
    ``TypeError`` inside IDA's own loop, and so is one that takes fewer
    parameters than the declaration has (``narrow``), because the declared ones
    with a default are still passed.  ``permissive`` -- the plugin's method
    accepts an argument IDA never passes -- costs nothing (round 207).
    """
    if required > sdk_required:
        return "stricter"
    if parameters < sdk_parameters:
        return "narrow"
    if required < sdk_required:
        return "permissive"
    return "fits"


#: The own names the package never mentions, and why.  ``Class.name`` ->
#: the reason, like ``UNREAD``: an entry is a decision, and one whose name the
#: package does mention now is stale.
OWN = {
    "pci_chooser_t.get_hierarychy":
        "kept for backwards compatibility (pci_chooser.py:325): an API of the "
        "chooser that a script outside this repository may still call",
    "pci_chooser_t.get_hierarychy_order":
        "the same, one line below (pci_chooser.py:330)",
}


def _protocol(name):
    """A Python protocol method: the interpreter calls it, no code names it."""
    return name.startswith("__") and name.endswith("__")


def _call_description(names, required):
    """``(a, b=1)``: a signature as the message can print it."""
    parts = []
    for position, name in enumerate(names):
        parts.append(name if position < required else name + "=...")
    return "(%s)" % ", ".join(parts)


def check_overrides(sdk, verbose=False):
    """Do the classes the plugin derives from IDA's use names the SDK's have?

    ``calls`` asks whether every name the plugin *calls* exists; this asks the
    other direction, for the classes the kernel calls *into*.  Three things are
    compared, and each is a mistake that stays silent at runtime:

    * a method the SDK's class has: an override, and the count is the answer to
      "how much of IDA's interface does this plugin implement";
    * a method it does not have: the class's own, which has to be named
      somewhere in the package or written down in ``OWN`` -- a name that is
      neither is a helper nothing calls;
    * a name that differs from the SDK's only by case: a typo that reads like
      an override and that IDA never calls.  That fails outright, as does a pure
      virtual left unimplemented.
    """
    mentions = package_mentions()
    signatures = harvest_signatures(sdk)
    classes = derived_classes()
    problems = []
    near, missing, unaccounted, unshaped, misshapen = [], [], [], [], []
    over = ours = attributes = base_fields = 0
    protocol = listed = attr_own = constructors = compared = 0
    sources = {}
    own_keys = set()
    required = set()
    for filename, name, module, base, node in classes:
        members = sdk_class_members(sdk, module, base)
        folded = {}
        for member in members:
            folded.setdefault(member.lower(), member)
        methods = [sub for sub in node.body
                   if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef))]
        defined = {method.name for method in methods}
        for method in methods:
            if method.name in members:
                over += 1
                if _protocol(method.name):
                    #: the class's own constructor (or another dunder): this
                    #: package calls it, not the kernel, so its shape is ours
                    constructors += 1
                    continue
                names, wanted, _vararg = _signature(method)
                shape, source, detail = callback_shape(sdk, signatures, base,
                                                       method.name)
                if shape is None:
                    unshaped.append((filename, name + "." + method.name, base,
                                     source or "nothing", detail or ""))
                    continue
                compared += 1
                sources[source] = sources.get(source, 0) + 1
                verdict = shape_verdict(len(names), wanted, shape[0], shape[1])
                if verdict != "fits":
                    misshapen.append((filename, name + "." + method.name, base,
                                      shape, names, wanted, verdict, detail))
                continue
            ours += 1
            key = name + "." + method.name
            own_keys.add(key)
            if method.name.lower() in folded:
                near.append((filename, key, folded[method.name.lower()]))
            elif _protocol(method.name):
                protocol += 1
            elif key in OWN:
                listed += 1
                if mentions.get(method.name):
                    problems.append("%s has a reason in OWN and the package "
                                    "mentions it now" % key)
            elif not mentions.get(method.name):
                unaccounted.append((filename, key))
        for virtual in sorted(pure_virtuals(sdk, base)):
            required.add((base, virtual))
            if virtual not in defined:
                missing.append((filename, name, base, virtual))
        for sub in node.body:
            if not isinstance(sub, ast.Assign):
                continue
            for target in sub.targets:
                if not isinstance(target, ast.Name):
                    continue
                attributes += 1
                if target.id in members:
                    base_fields += 1
                    continue
                attr_own += 1
                key = name + "." + target.id
                own_keys.add(key)
                if target.id.lower() in folded:
                    near.append((filename, key, folded[target.id.lower()]))
                elif key in OWN:
                    listed += 1
                    if mentions.get(target.id):
                        problems.append("%s has a reason in OWN and the package "
                                        "mentions it now" % key)
                elif not mentions.get(target.id):
                    unaccounted.append((filename, key))
    for key in sorted(OWN):
        if key not in own_keys:
            problems.append("%s is in OWN and no class of the plugin defines it "
                            "any more" % key)
    for filename, key, member in near:
        problems.append("%s defines `%s`, and the SDK's class has `%s`: only the "
                        "case differs, and nothing in IDA calls the name"
                        % (filename, key, member))
    for filename, name, base, virtual in missing:
        problems.append("%s derives %s from `%s` and does not implement the pure "
                        "virtual `%s()`" % (filename, name, base, virtual))
    for filename, key in unaccounted:
        problems.append("%s defines `%s`, which the SDK's class does not have, "
                        "and nothing in the package names it" % (filename, key))
    for filename, key, base, shape, names, wanted, verdict, detail in misshapen:
        problems.append(
            "%s defines `%s` as %s, and `%s` hands it %d of %d: %s -- %s"
            % (filename, key, _call_description(names, wanted), base, shape[0],
               shape[1], verdict, detail))
    for filename, key, base, source, detail in unshaped:
        problems.append("%s defines `%s`, whose shape `%s` declares in no place "
                        "this check can read (%s %s)"
                        % (filename, key, base, source, detail))
    problems.sort()
    for problem in problems:
        print("  ! " + problem)
    if verbose:
        for filename, name, module, base, node in classes:
            members = sdk_class_members(sdk, module, base)
            methods = [sub.name for sub in node.body
                       if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef))]
            mine = [method for method in methods if method not in members]
            print("    %-24s %-24s %2d of %2d methods are %s.%s's; %2d own: %s"
                  % (filename, name, len(methods) - len(mine), len(methods),
                     module, base, len(mine),
                     ", ".join(mine) if mine else "-"))
    print("overrides: %d classes derive from an IDA class; %d of their %d "
          "methods are the base's, %d their own (%d named elsewhere, %d a "
          "protocol, %d on the list, %d neither); %d names that differ only by "
          "case; %d pure virtuals of %d C++ bases, %d not implemented; %d "
          "class attributes, %d of them fields the kernel reads, %d of the %d "
          "own names unexplained; %d of the base's are constructors and %d are "
          "compared with a shape (%d a Python signature, %d the C++ "
          "declaration, %d the SDK's own examples), %d differently shaped, %d "
          "with no shape"
          % (len(classes), over, over + ours, ours,
             ours - protocol - listed - len(unaccounted), protocol, listed,
             len(unaccounted), len(near), len(required),
             len({base for base, _virtual in required}), len(missing),
             attributes, base_fields, len(unaccounted), ours + attr_own,
             constructors, compared, sources.get("python", 0),
             sources.get("header", 0), sources.get("example", 0),
             len(misshapen), len(unshaped)))
    return 1 if problems else 0


def check_coverage(sdk, verbose=False):
    """Does the API document mention every IDAPython name the plugin calls?

    The document says it covers "each IDAPython call the plugin relies on", so
    a called name that appears nowhere in it is either an uninteresting one
    (``ida_bytes.get_dword``) or a hole in the audit.  Both are fine to list;
    silence is not.
    """
    documentation = ""
    for path in doc_sources():
        with open(path, encoding="utf-8", errors="replace") as handle:
            documentation += handle.read()
    called = {}
    for _path, _lineno, key, _node in call_sites():
        module = key.split(".", 1)[0]
        if module == OWN_MODULE:
            continue
        called.setdefault(key, 0)
        called[key] += 1
    # A whole name, not a fragment: `is_code` is not covered by `is_code_ea`,
    # and `auto_wait` is not covered by `auto_wait_ex`.
    patterns = {key: re.compile(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])"
                                % re.escape(key.split(".", 1)[1]))
                for key in called}
    missing = sorted(key for key in called if not patterns[key].search(documentation))
    print("coverage: %d IDAPython names are called, %d of them are named in the "
          "documentation, %d are not" % (len(called), len(called) - len(missing),
                                         len(missing)))
    if verbose:
        for key in missing:
            print("  ? %-42s %d call site(s)" % (key, called[key]))
    return 0 if not missing else 1


# --------------------------------------------------------------------------
# signatures of the model
# --------------------------------------------------------------------------
def _mock_definitions():
    """(key, module, names, required, where) for every callable of the model."""
    definitions = []
    for path in mock_sources():
        module = os.path.basename(path)[:-3]
        if module in ("image", "structstore", "harness", "fakepe", "__init__"):
            continue
        tree = ast.parse(read_text(path))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                names, required, _vararg = _signature(node)
                definitions.append((module + "." + node.name, module, names, required,
                                    "%s:%d" % (os.path.basename(path), node.lineno)))
            elif isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if not isinstance(sub, ast.FunctionDef):
                        continue
                    names, required, _vararg = _signature(sub)
                    key = "%s.%s.%s" % (module, node.name, sub.name)
                    definitions.append((key, module, names, required,
                                        "%s:%d" % (os.path.basename(path), sub.lineno)))
    return definitions


def resolve_signature(key, signatures):
    """The documented signature for a model callable, or ``None``.

    Three rules, in order:

    * the key itself (``ida_idaapi.require``);
    * a ``py_<stem>`` fragment, which belongs to ``ida_<stem>`` and to nothing
      else (``py_idaapi.require`` is ``ida_idaapi.require``).  *Only* that
      mapping: ``idc.demangle_name(name, disable_mask)`` is a wrapper around
      ``ida_name.demangle_name(name, disable_mask, demangle)``, not the same
      function, and matching any module with the same short name produced two
      false mismatches before round 71 (§4.31);
    * a method, by class and method name across modules (``get_name`` of the
      dirtree cursor and of the model's helper are different things, so the
      class has to match).
    """
    signature = signatures.get(key)
    if signature is not None:
        return signature
    short = key.rsplit(".", 1)[-1]
    if key.count(".") == 1:
        module = key.split(".")[0]
        candidates = {k: v for k, v in signatures.items()
                      if k.endswith("." + short) and k.count(".") == 1
                      and k.startswith("py_")
                      and "ida_" + k.split(".")[0][3:] == module}
        return next(iter(candidates.values())) if len(candidates) == 1 else None
    if key.count(".") == 2:
        _module, cls, method = key.split(".")
        candidates = {k: v for k, v in signatures.items()
                      if k.endswith("." + cls + "." + method)}
        return next(iter(candidates.values())) if len(candidates) == 1 else None
    return None


def signature_shape(key):
    """Module-level function or method of a named class -- the owner, not the name."""
    parts = key.split(".")
    return ("module",) if len(parts) == 2 else ("method", parts[-2])


def near_miss(key, names, signatures):
    """The same function documented under another module's name, or ``None``.

    `ida_bytes.is_code(f)` is documented as `idc.is_code(f)`: the legacy module
    re-states `bytes.hpp`, and `ida_bytes.is_code` is in the export list without
    a signature of its own.  A short name is not evidence -- `tinfo_t.is_struct()`
    and `idc.is_struct(f)` share a name and nothing else -- so the owner shape
    (a module-level function, a method of a class of the same name) and the
    first parameter name have to match too, and there must be exactly one
    candidate (round 77).
    """
    short = key.rsplit(".", 1)[-1]
    if not names:
        return None
    mine = signature_shape(key)
    found = [other for other, (theirs, _required, _vararg) in signatures.items()
             if other != key and other.rsplit(".", 1)[-1] == short
             and signature_shape(other) == mine
             and theirs and theirs[0] == names[0]]
    return found[0] if len(found) == 1 else None


def signature_fits(names, required, sdk_names, sdk_required):
    """How the model's signature sits next to the documented one.

    ``permissive`` -- the model requires *fewer* arguments, so it accepts a call
    IDA rejects: the dangerous direction (`ida_name.demangle_name`, §4.37).
    ``stricter`` -- the model requires more, so it refuses a call IDA accepts.
    ``narrow`` -- the model takes fewer parameters, so a keyword IDA knows is
    unknown here (`ida_name.get_name(ea)` had no `gtn_flags`).
    ``fits`` -- nothing to see; the parameter names are compared separately,
    because a wrapper may rename one (`tid` against `strname`, §4.37).
    """
    if required < sdk_required:
        return "permissive"
    if required > sdk_required:
        return "stricter"
    if len(names) < len(sdk_names):
        return "narrow"
    return "fits"


def model_name_routes(sdk):
    """[(key, route, where)] for the module-level functions the model defines.

    A mock is allowed to have helpers, but not to have *API*: a name that is in
    no export list, no header and no Python file of the SDK is a name the model
    invented, and a test that uses it passes here and raises on IDA (round 76).
    """
    return [(key, name_route(sdk, key), where)
            for key, _module, _names, _required, where in _mock_definitions()
            if key.count(".") == 1 and not key.rsplit(".", 1)[-1].startswith("_")]


#: How a callable the SDK documents nowhere is still accounted for.  Round 223
#: asked the 41 names the summary called "neither the Python layer nor a header
#: mentions" what each of them *was*, and three answers came back: three the SDK
#: exports by name (its export list has them, and no header or Python file states
#: a signature -- the same list `check_surface()` trusts), thirty-five the model's
#: own by one of the three rules below, and three public names on an SDK type
#: that only a sentence can explain.
OWN_RULES = (
    ("mock", "a knob for the tests: `MOCK_`/`_MOCK_` in the name"),
    ("private", "a private helper of the model: the name starts with `_`"),
    ("private-class", "a member of a private class of the model, `_StdDirtree`"),
)

#: the model's own public names on an SDK type that no rule reaches, one each
OWN_CALLABLES = {
    "ida_typeinf.udt_type_data_t.append":
        "the model's own append, which is how the mock builds a "
        "`udt_type_data_t` (`ida_typeinf.py:329`) -- its class is plain Python "
        "and has no vector behind it, so it writes the method the vector would "
        "have given it (round 249: this sentence used to say the SDK has no "
        "`append` at all, which is not so)",
}


def own_callable(key):
    """``(rule, why)`` for a callable the SDK documents nowhere, else ``(None, None)``.

    A name the SDK's export list has is not one of these: it is `listed`, and the
    model's spelling of it is the SDK's own (round 223).
    """
    parts = key.split(".")
    short = parts[-1]
    owner = parts[-2] if len(parts) > 2 else ""
    if "MOCK_" in key:
        return OWN_RULES[0][0], OWN_RULES[0][1]
    if short.startswith("_"):
        return OWN_RULES[1][0], OWN_RULES[1][1]
    if owner.startswith("_"):
        #: the row says which private class, not the one round 223 found first
        return (OWN_RULES[2][0],
                "a member of a private class of the model, `%s`" % (owner,))
    if key in OWN_CALLABLES:
        return "named", OWN_CALLABLES[key]
    return None, None


def check_signatures(sdk, verbose=False, collect=None):
    """Does the model accept the arguments the SDK's *documented* signature takes?

    A test can only be as right as the model: if `ida_segment.get_segment_info`
    is modelled as `(si, ea)` while IDA wants `(si, ea, flags)`, the plugin can
    pass `GSI_NAME|GSI_SCLASS` and the model silently ignores it.  The mode is
    compared with `apidoc/*.py`/`pywraps/py_*.py`, by required-parameter count
    (a real incompatibility) and by parameter names (a hint, since the plugin
    may pass positionally).
    """
    signatures = harvest_signatures(sdk)
    wrappers = wrapper_signatures(sdk)
    #: the SDK's own registry of exported names -- the source `check_surface()`
    #: already decides "the SDK has this name" with (round 223)
    exported = sdk.brief()
    compared, required_diff, name_diff, unknown, swig = 0, [], [], [], []
    declared, declared_diff = [], []
    legacy_compared, narrow = [], []
    #: every short name the Python layer documents, with a signature or not
    mentioned = {key.rsplit(".", 1)[-1] for key in signatures}
    for key, module, names, required, where in _mock_definitions():
        signature = resolve_signature(key, signatures)
        legacy = None
        if signature is None:
            legacy = near_miss(key, names, signatures)
            if legacy is not None:
                signature = signatures[legacy]
        if signature is None:
            # Round 216: the Python layer is not the only place the SDK spells a
            # signature out.  A wrapper in `pywraps/` renamed by a `swig/*.i`
            # states it in C++ (`py_validate_name()`), and a module-level
            # function states it in its module's header -- both are what the
            # binding is generated from, so a name either one covers is not a
            # name the SDK is silent about.
            wrapper = wrappers.get(key)
            if wrapper is not None:
                declared.append((key, where, "wrapper", [wrapper]))
                fits, reason = model_fits_declaration(required, len(names),
                                                      [wrapper])
                if not fits:
                    declared_diff.append((key, where, "wrapper", names, required,
                                          wrapper, reason))
                continue
            route, declarations = declaration_arity(sdk, key)
            if declarations:
                declared.append((key, where, route, declarations))
                fits, reason = model_fits_declaration(required, len(names),
                                                      declarations)
                if not fits:
                    declared_diff.append((key, where, route, names, required,
                                          declarations, reason))
                continue
            short = key.rsplit(".", 1)[-1]
            # A protocol method and a name documented elsewhere keep their own
            # label: the export list has them too, and what tells a reader
            # something is that SWIG gives the one its shape and that the SDK
            # spells the other in another module.
            if short.startswith("__") and short.endswith("__"):
                kind = "protocol"
            elif short in mentioned:
                kind = "elsewhere"
            elif key in exported:
                # the SDK exports the name; it is the silence of the headers and
                # the Python layer that is unexplained, not the name (round 223)
                kind = "listed"
            else:
                rule, _why = own_callable(key)
                kind = "own" if rule else "unclassified"
            unknown.append((key, where, kind))
            continue
        if not signature[0] and signature[2]:
            # `def add_udm(self, *args)`: the SWIG wrapper documents the
            # overloads in the docstring, not in the signature
            swig.append((key, where))
            continue
        if legacy is None:
            compared += 1
        else:
            legacy_compared.append((key, where, legacy))
        sdk_names, sdk_required, _vararg = signature[:3]
        verdict = signature_fits(names, required, sdk_names, sdk_required)
        if verdict in ("permissive", "stricter"):
            required_diff.append((key, where, required, sdk_required, sdk_names,
                                  legacy, verdict))
        elif verdict == "narrow":
            narrow.append((key, where, len(names), len(sdk_names), legacy))
        elif names[:len(sdk_names)] != sdk_names[:len(names)]:
            name_diff.append((key, where, names, sdk_names))
    if collect is not None:
        collect["unknown"] = unknown
    kinds = [kind for _key, _where, kind in unknown]
    own_by_rule = sum(1 for key, _where, kind in unknown
                      if kind == "own" and own_callable(key)[0] != "named")
    own_named = sum(1 for key, _where, kind in unknown
                    if kind == "own" and own_callable(key)[0] == "named")
    by_wrapper = sum(1 for _k, _w, route, _d in declared if route == "wrapper")
    by_class = sum(1 for _k, _w, route, _d in declared if route == "class")
    print("signatures: %d callables in the model: %d compared with a documented "
          "signature, %d compared with the same function documented under "
          "another module's name, %d compared with the C++ declaration that "
          "generates the binding (%d of them a `pywraps/` wrapper a `swig/*.i` "
          "renames, %d a method of the class its key names), %d of the "
          "declared and %d of the documented with a "
          "different number of required arguments, %d with different parameter "
          "names, %d accepting fewer arguments than the SDK, %d are SWIG "
          "`*args`, %d not resolvable (%d the SDK exports by name and no header "
          "or Python file gives a signature, %d the model's own (%d by one of "
          "three rules, %d named one by one), %d Python protocol methods, %d a "
          "name that belongs elsewhere), and %d of them unclassified"
          % (len(_mock_definitions()), compared, len(legacy_compared),
             len(declared), by_wrapper, by_class, len(declared_diff),
             len(required_diff),
             len(name_diff), len(narrow), len(swig),
             len(unknown), kinds.count("listed"), kinds.count("own"),
             own_by_rule, own_named, kinds.count("protocol"),
             kinds.count("elsewhere"), kinds.count("unclassified")))
    for key, where, route, names, required, shape, reason in declared_diff:
        print("  ! %-34s %-22s %s: model takes %d, requires %d -- %s"
              % (key, where, route, len(names), required, reason))
    for key, where, ours, theirs, sdk_names, legacy, verdict in required_diff:
        print("  %-34s %-22s model takes %d, SDK requires %d (%s)  %s%s"
              % (key, where, ours, theirs, verdict, sdk_names,
                 " (documented as %s)" % legacy if legacy else ""))
    for key, where, ours, theirs, legacy in narrow:
        print("  - %-34s %-22s model accepts %d, SDK accepts %d  %s"
              % (key, where, ours, theirs, legacy or ""))
    routes = model_name_routes(sdk)
    counts = {}
    for _key, route, _where in routes:
        counts[route] = counts.get(route, 0) + 1
    nowhere = [(key, where) for key, route, where in routes if route is None]
    print("signatures: of the %d module-level functions the model defines, %d "
          "are in the export list, %d only in the SDK's Python source, %d nowhere%s"
          % (len(routes), counts.get("export", 0) + counts.get("header", 0),
             counts.get("python", 0), len(nowhere),
             (": " + ", ".join("%s (%s)" % pair for pair in nowhere))
             if nowhere else ""))
    if verbose:
        for key, where, ours, theirs in name_diff:
            print("  ? %-34s %-22s model %s, SDK %s" % (key, where, ours, theirs))
        for key, where, legacy in legacy_compared:
            print("  = %-34s %-22s documented as %s" % (key, where, legacy))
        for key, where, route, declarations in declared:
            print("  = %-34s %-22s %s: %s"
                  % (key, where, route,
                     ", ".join(str(shape[:3]) for shape in declarations[:3])))
        for key, where, kind in unknown:
            if kind == "own":
                why = own_callable(key)[1]
            elif kind == "listed":
                why = ("the export list has the name; no header or Python file "
                       "states a signature")
            elif kind == "protocol":
                why = "a Python protocol method: no signature is documented"
            elif kind == "elsewhere":
                why = "the name is documented, with another signature"
            else:
                why = "NOT ACCOUNTED FOR: the SDK does not export it, no rule owns it"
            print("  %s %-34s %-22s %s"
                  % ({"listed": "+", "own": "=", "protocol": "~", "elsewhere": ">",
                      "unclassified": "!"}[kind], key, where, why))
    return 1 if (required_diff or nowhere or declared_diff
                 or kinds.count("unclassified")) else 0


# --------------------------------------------------------------------------
# arguments the model never reads
# --------------------------------------------------------------------------
def unread_parameters():
    """[(key, [parameter, ...], where)] for every parameter the model ignores.

    ``key`` is ``module.function`` or ``module.Class.method``.  ``self``/``cls``
    are not parameters of the API and are skipped; a ``*args``/``**kwargs``
    parameter counts as read (the body spreads it or ignores it by design).
    """
    found = []
    for path in sorted(mock_sources()):
        module = os.path.basename(path)[:-3]
        if module in ("image", "structstore", "harness", "fakepe", "__init__"):
            continue
        tree = ast.parse(read_text(path))
        for node, owner in _walk_definitions(tree):
            names = [a.arg for a in node.args.posonlyargs + node.args.args]
            if names and names[0] in ("self", "cls"):
                names = names[1:]
            names += [a.arg for a in node.args.kwonlyargs]
            if not names:
                continue
            used = {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}
            dead = [name for name in names if name not in used]
            if dead:
                key = module + "." + (owner + "." if owner else "") + node.name
                found.append((key, dead, "%s:%d" % (module + ".py", node.lineno)))
    return found


def _walk_definitions(tree, owner=""):
    """(function node, class name or "") for every function in the tree."""
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            yield node, owner
        elif isinstance(node, ast.ClassDef):
            for inner in _walk_definitions(node, node.name):
                yield inner


def check_arguments(sdk, verbose=False):
    """Does the model read every parameter it declares?

    A parameter the model ignores is the same danger as a signature that is too
    loose: the plugin can pass a value, the model can answer as if it had not,
    and a test passes that would fail in IDA.  Rounds 68 and 69 found two by
    accident (``get_chooser_rows(what)``, ``add_func(end)``); this is the sweep.
    A parameter may still be ignored -- most of them name a window, a toolbar
    or a flag the model has no layer for -- but the decision has to be written
    down in §4.30.
    """
    documentation = []
    for path in doc_sources():
        with open(path, encoding="utf-8", errors="replace") as handle:
            documentation.extend(handle.read().splitlines())
    #: the list is a table inside item 30 of the document, so its rows are
    #: indented by the item's margin: reading only the rows at column 0 missed
    #: all forty of them from round 256, which indented them to make the table
    #: whole -- 57 parameters went from "on the list" to "not"
    rows = [line for line in documentation if line.lstrip().startswith("| `")]
    dead = unread_parameters()
    missing = []
    for key, params, where in dead:
        for param in params:
            if not any(key in row and param in row for row in rows):
                missing.append((key, param, where))
    total = sum(len(params) for _key, params, _where in dead)
    print("arguments: %d parameters of the model are never read, %d of them are on "
          "the §4.30 list, %d are not"
          % (total, total - len(missing), len(missing)))
    if verbose:
        for key, param, where in missing:
            print("  ? %-44s %-16s %s" % (key, param, where))
    return 0 if not missing else 1


# --------------------------------------------------------------------------
# citations
# --------------------------------------------------------------------------
CITATION = re.compile(r"(?:((?:[A-Za-z_0-9.-]+/)*[A-Za-z_0-9]+\.(?:hpp|h|py|cpp|i|brief)))?"
                      r":(\d+)")
#: the tail of a range citation: ``name.hpp:56-86``, ``idp.hpp:459-474``.
RANGE = re.compile(r"\s*-\s*(\d+)")

#: what can sit in front of a bare ``:NNN`` and make it a Python slice rather
#: than a line of the file the sentence cited last (round 81)
SLICE_BEFORE = "][0123456789"


def citations_in(line):
    """``(file, line, position, end)`` for each citation on ``line``.

    A bare ``:NNN`` continues the file cited before it, which is what the
    documentation writes when it cites one header twice: ``name.hpp:57, :81``.
    Two things that are not citations were being read as if they were, because a
    number in front of a colon is enough for the rule (round 81):

    - a clock: ``"generated": "2026-11-08T10:30:00"`` says ``:30`` and ``:00``,
      two lines of whatever file the sentence cited last (six were counted);
    - a Python slice: ``row[:8]``, ``row[1:240]``, ``names[:10]`` -- and every
      slice in a test module became a line of the header it had just cited.

    A bracket or a digit in front of the colon is therefore not a citation; a
    space, a backtick, a comma or an opening parenthesis is.
    """
    for match in CITATION.finditer(line):
        name, number = match.group(1), int(match.group(2))
        if not name and match.start() > 0 and line[match.start() - 1] in SLICE_BEFORE:
            continue
        yield (name, number, match.start(), match.end())


def _cited_files():
    for path in doc_sources() + plugin_sources() + \
            sorted(glob.glob(os.path.join(REPO, "tests", "*.py"))) + mock_sources():
        yield path, read_text(path).split("\n")


#: an empty line, or one that holds nothing but a brace (``{``, ``}``, ``};``):
#: a citation that lands there is off by N and no judgement is needed.
BLANKISH = re.compile(r"^\s*(?:[{}];?)?\s*$")

#: a Doxygen field in a doc comment (``/// \param maxea not included``).
DOC_FIELD = re.compile(r"\\(param|return|retval|note|warning)\b|"
                       r":(param|return|returns|rtype):")


def citation_vocabulary(sdk):
    """``ida_bytes`` -> the names that module exports, from the SDK's own list.

    A citation into a header has to name something the header's module exports
    (``name.hpp`` -> ``ida_name``), because that is what a reader can check.
    """
    exports = {}
    for entry in sdk.brief():
        module, _, rest = entry.partition(".")
        exports.setdefault(module, set()).add(rest.rsplit(".", 1)[-1].lower())
    return exports


def citation_kind(span, vocabulary):
    """What a cited span of a header is: ``definition``, ``parameter`` or ``nothing``.

    ``definition`` -- it names a symbol the header's module exports, which is
    what a citation into a header is for.  ``parameter`` -- it is the doc
    comment for a parameter or a return value, which names no symbol because it
    describes one; the caller checks the parameter separately.  ``nothing`` --
    a bare statement, a brace, the middle of a parameter list: a reader cannot
    check a claim against it (§4.32).
    """
    text = " ".join(span)
    identifiers = {w.lower() for w in re.findall(r"[A-Za-z_]\w*", text)}
    if identifiers & vocabulary:
        return "definition"
    if DOC_FIELD.search(text):
        return "parameter"
    return "nothing"


#: a phrase the text puts in quotation marks, but not the ``"""`` of a docstring
#: and not a piece of code (a signature, a comparison, a flagged value).
QUOTED = re.compile(r'(?<!")"([^"\n]{12,})"(?!")|\u201c([^\u201d\n]{12,})\u201d')

#: how far above and below a citation its doc comment may be: IDA writes the
#: comment above the declaration, the Python layer writes it below.
COMMENT_ABOVE, COMMENT_BELOW = 16, 25


def normalise(text):
    """Whitespace, emphasis, comment markers and ``\\return`` do not change a quote.

    A sentence in a header runs over three ``///<`` lines and the markers are
    inside the join: ``replace invalid characters silently ... will be replaced
    by '_'`` is one sentence in name.hpp:57-60.
    """
    text = text.replace("**", "").replace("`", "").replace("\\", " ")
    text = re.sub(r"//+[<!]?", " ", text)
    return re.sub(r"\s+", " ", text).strip().lower()


def table_cells(line):
    """The spans a Markdown table row is divided into (``|`` not ``\\|``)."""
    if not line.lstrip().startswith("|"):
        return [(0, len(line))]
    bounds = [match.start() for match in re.finditer(r"(?<!\\)\|", line)]
    cells = list(zip([0] + [bound + 1 for bound in bounds], bounds + [len(line)]))
    # the empty stretches before the leading `|` and after the trailing one
    return [cell for cell in cells if line[cell[0]:cell[1]].strip()]


def same_cell(cells, position, other):
    """Is ``other`` in the same table cell as ``position``? (Same line otherwise.)"""
    for start, stop in cells:
        if start <= position < stop:
            return start <= other < stop
    return False


def quoted_phrases(line):
    """The phrases a line quotes, as lists of fragments.

    An ellipsis splits a quote into fragments, and every fragment has to be
    found: ``"Replace invalid characters silently … all invalid chars"`` is two
    quotations of the same comment.  Fragments under three words are dropped --
    a two-word quotation cannot be told from emphasis.
    """
    quotes = []
    for match in QUOTED.finditer(line):
        text = match.group(1) or match.group(2)
        if any(ch in text for ch in "()=<>{}|"):
            continue                        # a call, a comparison, a flag
        parts = [part.strip(" ,;:") for part in
                 re.split(r"\s*(?:\.\.\.|\u2026)\s*", text)]
        parts = [part for part in parts if len(part.split()) >= 3]
        if parts:
            quotes.append((match.start(), [normalise(part) for part in parts]))
    return quotes


def repo_file(name):
    """The lines of a file of *this* repository a document cites, or ``None``.

    A citation into the repository -- ``tests/mock_ida/ida_pro.py:3`` in
    `docs/ida-9.5-api-check.md` -- used to be reported as "no such file in the
    SDK": `local_files()` is a list of *basenames* and `tests/mock_ida/` is
    deliberately not in it, because the SDK has ``idc.py`` and ``ida_kernwin.py``
    of its own.  The SDK is tried first, so nothing about that reasoning moves; a
    name the SDK does not have is looked for under the repository root, and the
    line number has to be there too.
    """
    if not name or "/" not in name:
        return None
    path = os.path.normpath(os.path.join(REPO, name))
    if not path.startswith(REPO + os.sep) or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read().split("\n")
    except OSError:
        return None


def check_citations(sdk, verbose=False):
    hard, soft, blank, code, quotes = [], [], [], [], []
    total = named = param_ok = quoted = 0
    exports = citation_vocabulary(sdk)
    model_names = {n.lower() for n in _mock_names()}
    for path, lines in _cited_files():
        current = None
        for lineno, line in enumerate(lines, 1):
            # what each citation on this line points at, for the quotation check
            windows = []
            cells = table_cells(line)
            for name, start, position, after in citations_in(line):
                if name:
                    current = name
                if current is None or current in LOCAL_FILES:
                    continue
                source = sdk.by_name(current)
                if source is None:
                    # a citation into this repository: the file and the line
                    here = repo_file(current)
                    if here is not None:
                        total += 1
                        if start < 1 or start > len(here):
                            hard.append((path, lineno, current, start,
                                         "line past the end of the file"))
                        else:
                            code.append((path, lineno, current, start,
                                         here[start - 1].strip()[:60]))
                        continue
                    if current.endswith((".hpp", ".h", ".brief", ".i", ".py", ".cpp")):
                        hard.append((path, lineno, current, start, "no such file in the SDK"))
                        current = None
                    continue
                text = sdk.lines(source)
                total += 1
                if text is None or start > len(text):
                    hard.append((path, lineno, current, start, "line past the end"))
                    continue
                # A range has to be judged as a range: the point of `:56-86` is
                # that the first line need not name the symbol (`idp.hpp:459-474`
                # starts at `#define PLFM_386 0`, and the range holds the rest).
                tail = RANGE.match(line, after)
                end = int(tail.group(1)) if tail else None
                if end is not None and end > len(text):
                    hard.append((path, lineno, current, start,
                                 "the range ends at %d, the file has %d lines"
                                 % (end, len(text))))
                    continue
                stop = end if end is not None and end >= start else start
                span = text[start - 1:stop]
                # The comment that belongs to a cited line: IDA writes it above
                # the declaration, the Python layer writes it below.
                windows.append((position, normalise(" ".join(
                    text[max(0, start - 1 - COMMENT_ABOVE):min(len(text), stop + COMMENT_BELOW)]))))
                if BLANKISH.match(text[start - 1]):
                    # a citation to an empty or brace-only line is off by N
                    blank.append((path, lineno, current, start, text[start - 1].strip()[:20]))
                    continue
                # A citation into code (a pywrap, the Python layer) documents
                # behaviour -- "the adapter forces CFEAT_* on" -- and names no
                # symbol by design, so only headers are judged by name (§4.32).
                base = current.rsplit("/", 1)[-1]
                if not base.endswith((".hpp", ".h")) or base.startswith("py_"):
                    code.append((path, lineno, current, start, span[0].strip()[:60]))
                    continue
                stem = base.rsplit(".", 1)[0]
                vocabulary = model_names | exports.get("ida_" + stem, set())
                kind = citation_kind(span, vocabulary)
                if kind == "definition":
                    named += 1
                elif kind == "parameter":
                    # Only ``\param`` is checked by name -- a ``\return`` line
                    # makes a claim about a value, and the sentence making it
                    # need not repeat any name at all.  The words of the whole
                    # citing line count: a docstring wraps, and the parameter a
                    # citation is about is often named after the citation
                    # (``bytes.hpp:116/162/170 -- maxea is excluded``).
                    fields = [f[0] or f[1] for f in DOC_FIELD.findall(" ".join(span))]
                    words = {w.lower() for w in re.findall(r"[A-Za-z_]\w*", line)}
                    params = set(re.findall(r"\\param\s+(\w+)", " ".join(span)))
                    if not params or params & words:
                        param_ok += 1
                    else:
                        soft.append((path, lineno, current, start,
                                     "%s:%d  %s  (fields: %s)" % (
                                         current, start, span[0].strip()[:50],
                                         ", ".join(sorted(set(fields))))))
                else:
                    soft.append((path, lineno, current, start,
                                 "%s:%d%s  %s" % (
                                     current, start,
                                     "" if end is None else "-%d" % end,
                                     span[0].strip()[:60])))
            # A phrase in quotation marks next to a citation is the SDK's words,
            # and has to be in the file it cites, near the line it cites (§4.34).
            for position, fragments in quoted_phrases(line):
                if not windows:
                    continue
                # Any of the places the sentence cites will do: it may cite a
                # declaration, the comment above it and the Python wrapper in
                # one breath, and the quotation belongs to one of them.  In a
                # table only the row's own cell counts, because the other cells
                # quote something else -- the claims §3 reviews are quotations
                # of the *code*, verified by the cell beside them.
                nearby = [window for position_of, window in windows
                          if same_cell(cells, position, position_of)]
                if not nearby:
                    # The first cell of a table row states the claim and the
                    # cells after it cite the source, so a quotation there is
                    # the claim under review and not a quotation of the SDK
                    # (§3).  Anywhere else the whole line is the sentence.
                    first = cells[0]
                    if len(cells) > 1 and first[0] <= position < first[1]:
                        continue
                    nearby = [window for _position, window in windows]
                missing = [fragment for fragment in fragments
                           if not any(fragment in window for window in nearby)]
                if missing:
                    quotes.append((path, lineno, missing[0], fragments))
                else:
                    quoted += 1
    print("citations: %d resolved, %d hard errors, %d at a blank/brace line; "
          "of the header citations %d name a symbol their module exports, %d are "
          "the comment for the parameter the sentence names, %d point into code "
          "(behaviour, not a name); %d quoted phrases, %d of them in the cited "
          "file; %d worth a look"
          % (total - len(hard) - len(blank), len(hard), len(blank), named,
             param_ok, len(code), quoted + len(quotes), quoted, len(soft)))
    for path, lineno, name, start, why in hard:
        print("  %-30s:%-5d %s:%d  %s" % (os.path.relpath(path, REPO), lineno, name, start, why))
    for path, lineno, name, start, cited in blank:
        print("  ! %-30s:%-5d %s:%-6d %s"
              % (os.path.relpath(path, REPO), lineno, name, start, cited))
    # The list is short enough to print every time: these are citations a reader
    # cannot check, so each one is either fixed or explained (§4.32, §4.34).
    for path, lineno, name, start, cited in soft:
        print("  ? %-30s:%-5d %s:%-6d %s"
              % (os.path.relpath(path, REPO), lineno, name, start, cited))
    for path, lineno, missing, fragments in quotes:
        print("  q %-30s:%-5d %-38s %r not in the cited file"
              % (os.path.relpath(path, REPO), lineno, " | ".join(fragments)[:38], missing))
    if verbose:
        for path, lineno, name, start, cited in code:
            print("  c %-30s:%-5d %s:%-6d %s"
                  % (os.path.relpath(path, REPO), lineno, name, start, cited))
    return 1 if (hard or blank) else 0


# --------------------------------------------------------------------------
# form: the dialog's text, compiled by the SDK's own IDAPython
# --------------------------------------------------------------------------
#: The module of the plugin that holds the format string of the options dialog.
FORM_MODULE = "pci_config_form"


def mock_idakernwin():
    """The mock ``ida_kernwin``, imported as the offline tests import it."""
    for path in (os.path.join(REPO, "tests", "mock_ida"),
                 os.path.join(REPO, "tests"), REPO):
        if path not in sys.path:
            sys.path.insert(0, path)
    import ida_kernwin
    return ida_kernwin


def _no_op_module(name):
    """A module whose every name is a no-op: what ``CompileEx()`` never calls.

    ``CompileEx()`` reads the form text and the controls; the SWIG functions
    around it are what this check does without.
    """
    import types

    stub = types.ModuleType(name)
    stub.__getattr__ = lambda attr: (lambda *a, **k: 0)
    return stub


def load_sdk_wrapper(path):
    """Import the SDK's ``pywraps/py_kernwin_askform.py`` against the mock.

    That file is not a module of its own -- it is pasted into ``ida_kernwin``
    when IDAPython is built -- so what it expects of its neighbours has to be
    supplied: the two SWIG modules it calls (stubbed: this check never opens a
    form) and the ``ida_pro`` names it subclasses at import time.
    """
    import importlib.util
    import types

    import ida_idaapi
    import ida_pro

    if not hasattr(ida_idaapi, "py_clinked_object_t"):
        class py_clinked_object_t(object):
            def __init__(self, *args, **kwargs):
                self.clink_ptr = 0
        ida_idaapi.py_clinked_object_t = py_clinked_object_t

    class ProShim(types.ModuleType):
        """``ida_pro`` with a dummy for every name the fragment subclasses."""

        def __getattr__(self, name):
            value = type(name, (object,), {
                "__init__": lambda self, *a, **k: None, "clink_ptr": 0})
            setattr(self, name, value)
            return value

    shim = ProShim("ida_pro")
    for key in dir(ida_pro):
        if not key.startswith("__"):
            setattr(shim, key, getattr(ida_pro, key))
    shim.MAXSTR = 1024
    shim.MAXNAMELEN = 512
    saved_modules = {name: sys.modules.get(name)
                     for name in ("ida_pro", "_ida_kernwin", "_ida_idaapi")}
    sys.modules["ida_pro"] = shim
    sys.modules["_ida_kernwin"] = _no_op_module("_ida_kernwin")
    sys.modules["_ida_idaapi"] = _no_op_module("_ida_idaapi")
    try:
        spec = importlib.util.spec_from_file_location("sdk_py_kernwin_askform",
                                                      path)
        wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wrapper)
    finally:
        for name, previous in saved_modules.items():
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous
    wrapper._ida_kernwin = _no_op_module("_ida_kernwin")
    return wrapper


def sdk_compiled(wrapper, text, controls, mock):
    """The format string the SDK's ``CompileEx()`` writes for this dialog."""
    form_class = wrapper.Form
    real = {}
    for name, control in controls.items():
        names = getattr(control, "names", None)
        if names is None:
            real[name] = form_class.FormChangeCb(lambda fid: 1)
        elif isinstance(control, mock.Form.RadGroupControl):
            real[name] = form_class.RadGroupControl(tuple(names))
        else:
            real[name] = form_class.ChkGroupControl(tuple(names))
    form = form_class(text, real)
    form.AddControls(real)
    args = form.CompileEx(form.form)
    return args[0].decode("utf-8")


def form_verdict(compiled, model):
    """What is wrong with the compiled text; ``[]`` when nothing is.

    ``compiled`` is what the SDK writes, ``model`` what ``tests/mock_ida``
    writes for the same text.  The model is what every test of the dialog
    trusts, so the two have to agree character for character (round 152), and
    the *SDK's* string has to satisfy IDA: one ``%/`` and no other ``%``
    (kernwin.hpp:7916-7920), a field id of its own for every field
    (kernwin.hpp:8030), and no colon in a label, which starts the type
    (kernwin.hpp:7925-7927).
    """
    problems = []
    if compiled != model:
        problems.append("the mock's CompileEx() model and the SDK's disagree")
    if compiled.count("%") != 1 or compiled.count("%/") != 1:
        problems.append("a '%' that is not the one change callback")
    ids = re.findall(r"[CR](\d+)", compiled)
    # the id of a group is written bare, between the brackets that close its
    # last item: ``<...:C10>2>`` -- the second number is the group's field id
    ids += re.findall(r">(\d+)>", compiled)
    twice = sorted({one for one in ids if ids.count(one) > 1})
    if twice:
        problems.append("field id(s) used twice: %s" % ", ".join(twice))
    for body in re.findall(r"<([^<>]*)>", compiled):
        body = body.split("#")[-1]
        if body.count(":") > 1:
            problems.append("the label '%s' holds a colon" % body)
    return problems


def check_form(sdk, verbose=False):
    path = sdk.by_name("py_kernwin_askform.py")
    if path is None:
        print("form: the SDK has no pywraps/py_kernwin_askform.py")
        return 1
    mock = mock_idakernwin()
    import pyclassinformer.pci_config_form as form_module
    try:
        dialog = form_module.pci_form_t(dirtree=True)
    except Exception as error:                  # the dialog is what is wrong
        print("form: the dialog's text does not compile under the model of it"
              " (%s: %s)" % (type(error).__name__, error))
        return 1
    text, controls = dialog.args[0], dialog.args[1]
    try:
        wrapper = load_sdk_wrapper(path)
        compiled = sdk_compiled(wrapper, text, controls, mock)
    except Exception as error:                  # the SDK moved, not the plugin
        print("form: the SDK's CompileEx() could not be run (%s: %s)"
              % (type(error).__name__, error))
        return 1
    model = mock.Form.MOCK_compile(text, controls)
    problems = form_verdict(compiled, model)
    fields = re.findall(r"[CR](\d+)", compiled)
    print("form: %d fields, %d with an id of their own, %d '%%/', the model %s"
          % (len(fields), len(set(fields)), compiled.count("%/"),
             "agrees with the SDK" if compiled == model else "differs"))
    for problem in problems:
        print("  ! " + problem)
    if verbose:
        print(compiled)
    return 1 if problems else 0


# --------------------------------------------------------------------------
# controls: what the mock's form controls answer, against the SDK's own
# --------------------------------------------------------------------------
#: The text both forms are built from: the plugin's two groups.  A group is
#: written as its items and one id after the last of them
#: (kernwin.hpp:8022-8036), so a step names an item and means the same thing
#: on both sides.
CONTROLS_TEXT = ("T\n"
                 "{FormChangeCb}\n"
                 "<Only .rdata:{rdata}> <All data:{alldata}>{search_area}>\n"
                 "<Report only:{report_only}> <RTTI:{rtti}> "
                 "<Summary:{summary}>{acts}>")

#: What a dialog is asked to do, in an order a user could do it.  The second
#: step is the one of round 154: the setter of a radio item ignores the value
#: and *selects* the item, so "off" is not an answer a radio group has.
CONTROL_STEPS = (
    ("fresh", ()),
    ("alldata.selected = False", (("alldata", "selected", False),)),
    ("rdata.selected = True", (("rdata", "selected", True),)),
    ("report_only.checked = True", (("report_only", "checked", True),)),
    ("summary.checked = False", (("summary", "checked", False),)),
    ("rtti.checked = True", (("rtti", "checked", True),)),
)


def control_state(form):
    """What the two groups of a form hold, as one tuple a check can compare."""
    return (form.search_area.value, form.rdata.selected, form.alldata.selected,
            form.acts.value, form.report_only.checked, form.rtti.checked,
            form.summary.checked)


def two_groups(form_class):
    """The controls of the check: a two-item radio group and a three-item
    checkbox group, built by whichever ``Form`` class is passed."""
    return {"FormChangeCb": form_class.FormChangeCb(lambda fid: 1),
            "search_area": form_class.RadGroupControl(("rdata", "alldata")),
            "acts": form_class.ChkGroupControl(("report_only", "rtti",
                                                "summary"))}


def sdk_form(form_class):
    """A form of the SDK's class, compiled the way ``Compile()`` compiles it.

    ``CompileEx()`` is where the SDK gives each item its position
    (py_kernwin_askform.py:1147-1151) -- and it needs no running IDA, which
    the ``form`` check already relies on.
    """
    controls = two_groups(form_class)
    form = form_class(CONTROLS_TEXT, controls)
    form.AddControls(controls)                  # what Compile() does first
    form.CompileEx(form.form)                   # ... and then (:1203-1206)
    return form


def mock_form(form_class):
    """The same form of the mock's class: it creates and positions its items."""
    form = form_class(CONTROLS_TEXT, two_groups(form_class))
    form.Compile()
    return form


def controls_verdict(sdk_side, mock_side):
    """Where the mock's controls answer differently; ``[]`` when nowhere.

    Both forms are written to in the same order and asked the same question
    after each write.  The mock is what every test of the dialog trusts, so a
    disagreement is a test that would pass with the wrong answer (round 154).
    """
    problems = []
    for label, writes in CONTROL_STEPS:
        for name, attribute, value in writes:
            setattr(getattr(sdk_side, name), attribute, value)
            setattr(getattr(mock_side, name), attribute, value)
        answers = (control_state(sdk_side), control_state(mock_side))
        if answers[0] != answers[1]:
            problems.append("%s: the SDK answers %r, the mock answers %r"
                            % (label, answers[0], answers[1]))
    return problems


def check_controls(sdk, verbose=False):
    """Do the mock's form controls answer like the SDK's own classes?

    The ``form`` check compiles the dialog's *text* with the SDK's IDAPython;
    this one asks the controls themselves.  The mock kept one flag per radio
    item, so ``selected = False`` was an answer it could hold -- the SDK's
    setter ignores the value and selects the item, and the dialog therefore
    opened on the wrong search area for every run (round 154).
    """
    path = sdk.by_name("py_kernwin_askform.py")
    if path is None:
        print("controls: the SDK has no pywraps/py_kernwin_askform.py")
        return 1
    mock = mock_idakernwin()
    try:
        wrapper = load_sdk_wrapper(path)
        sdk_side = sdk_form(wrapper.Form)
        mock_side = mock_form(mock.Form)
    except Exception as error:                  # the SDK moved, not the plugin
        print("controls: the two forms could not be built (%s: %s)"
              % (type(error).__name__, error))
        return 1
    try:
        problems = controls_verdict(sdk_side, mock_side)
    except Exception as error:            # a model that cannot answer at all
        print("controls: a form of the model cannot answer for its controls"
              " (%s: %s)" % (type(error).__name__, error))
        return 1
    print("controls: %d steps, %d the mock and the SDK answer differently"
          % (len(CONTROL_STEPS), len(problems)))
    for problem in problems:
        print("  ! " + problem)
    if verbose:
        print("  the SDK's answer after the last step: %r"
              % (control_state(sdk_side),))
    return 1 if problems else 0


# --------------------------------------------------------------------------
# counts: the numbers this script prints are the numbers the documentation
# quotes, and the documentation is edited by hand
# --------------------------------------------------------------------------
#: the line each check prints first, and the only one `counts` compares.
SUMMARY = re.compile(r"^(arguments|calls|surface|constants|coverage|answers|"
                     r"signatures|citations|form|controls|overrides|unknowns|"
                     r"contents|in nothing): ")

#: the block in the documentation that holds that output verbatim.
COUNTS_BEGIN = "<!-- sdk_check:begin"
COUNTS_END = "<!-- sdk_check:end"

COUNT_DOC = os.path.join(REPO, "docs", "ida-9.5-api-check.md")


# --------------------------------------------------------------------------
# unknowns: every name this comparison cannot settle, in one place
# --------------------------------------------------------------------------
#: The three checks that end in "and the rest are listed here" are `signatures`
#: (78 callables), `surface` (90 names) and `constants` (6).  Their summaries
#: gave the counts and their verbose output gave the rows, but there was no
#: place a reader could see the whole of "what is still unknown" -- 174 names
#: over three checks -- and no gate that the three lists together were that
#: number (round 231).  This block is written by `unknowns --update` and
#: checked by `unknowns`, so the table cannot drift from what the checks say.
UNKNOWNS_BEGIN = "<!-- unknowns:begin"
UNKNOWNS_END = "<!-- unknowns:end"
UNKNOWNS_DOC = os.path.join(REPO, "docs", "inventory.md")


def _quiet(runner, sdk, collect):
    with contextlib.redirect_stdout(io.StringIO()):
        runner(sdk, collect=collect)


#: The SDK's own list of the Python API: one dotted name per line -- `module`,
#: `module.name` or `module.Class.name` -- generated by IDAPython's build.  The
#: three checks that feed `unknowns` read the headers, `pywraps/` and the Python
#: layer; a name SWIG generates is in none of them and is in this file, which
#: gives the name and the class it is on and no signature (round 248).
API_CONTENTS = os.path.join("plugins", "idapython", "api_contents.brief")

#: where the SDK's own Python lives, for the third way a name is settled
SDK_PYTHON = ("swig", "python", "pywraps")


def api_contents(sdk):
    """``{dotted name: line}`` -- what the SDK's own API contents file lists."""
    cached = getattr(sdk, "_api_contents", None)
    if cached is not None:
        return cached
    table = {}
    for number, line in enumerate(sdk.lines(sdk.path(API_CONTENTS)) or [], 1):
        line = line.strip()
        if line and not line.startswith("#"):
            table.setdefault(line, number)
    sdk._api_contents = table
    return table


#: the model's classes, read once: `model_bases()` is asked 174 times per walk
_MODEL_BASES = {}


def model_bases(path=None):
    """``{class: [its public bases]}`` -- the classes the model is written with."""
    key = path or "<the model>"
    if key in _MODEL_BASES:
        return _MODEL_BASES[key]
    table = {}
    for source in ([path] if path else mock_sources()):
        for node in ast.walk(ast.parse(read_text(source))):
            if not isinstance(node, ast.ClassDef):
                continue
            names = [getattr(base, "id", None) or getattr(base, "attr", None)
                     for base in node.bases]
            table[node.name] = [name for name in names
                                if name and not name.startswith("_")]
    _MODEL_BASES[key] = table
    return table


def sdk_uses(sdk, cls, how):
    """``(file, line)`` where the SDK's own Python uses a ``cls`` as ``how``.

    ``how`` is ``for`` (it iterates one), ``len`` (it asks its length) or
    ``index`` (it subscripts one), and the file is read for a variable that a
    ``cls()`` was assigned to: the SDK's own code is the evidence that the
    model's dunder is the SDK's answer rather than the model's invention --
    `typeinf.i` iterates a ``udt_type_data_t`` the way the package does.
    """
    pattern = {"for": r"\bfor\s+\w+(\s*,\s*\w+)?\s+in\s+{}\b",
               "len": r"\blen\(\s*{}\s*\)",
               "index": r"\b{}\s*\["}[how]
    for folder in SDK_PYTHON:
        sources = sorted(glob.glob(sdk.path("plugins", "idapython", folder, "*.i")) +
                         glob.glob(sdk.path("plugins", "idapython", folder, "*.py")))
        for source in sources:
            names = set()
            for number, line in enumerate(sdk.lines(source) or [], 1):
                found = re.search(r"\b(\w+)\s*=\s*{}\(".format(re.escape(cls)) + r"\)",
                                  line)
                if found:
                    names.add(found.group(1))
                for name in names:
                    if re.search(pattern.format(re.escape(name)), line):
                        return (os.path.relpath(source, sdk.path("plugins", "idapython")),
                                number)
    return None


#: the SDK's `%template` instantiations, and the C++ types they stand for
_TEMPLATES = {}

#: the SDK's `qvector` typedefs and the types that derive from one
_VECTORS = {}


def swig_templates(sdk):
    """``{c++ type: (python name, "file:line")}`` -- the SDK's own `%template`s.

    A `qvector<T>` is not a class the SDK documents under that spelling: its
    `swig/*.i` instantiates it, ``%template(chooser_row_info_vec_t)
    qvector<chooser_row_info_t>;`` (``kernwin.i:87``), and the Python layer's
    list carries the members under the instantiation's name.  That is the two
    hops between a header's ``typedef qvector<chooser_row_info_t> …`` and the
    ``append`` a model writes (round 249).
    """
    if sdk.root in _TEMPLATES:
        return _TEMPLATES[sdk.root]
    table = {}
    for source in sorted(glob.glob(os.path.join(sdk.idapython, "swig", "*.i"))):
        for number, line in enumerate(sdk.lines(source) or [], 1):
            found = re.search(re.escape("%") + r"template\(\s*(\w+)\s*\)\s*"
                                              r"([\w<>:, ]+?)\s*;", line)
            if not found:
                continue
            cxx = re.sub(r"\s+", "", found.group(2))
            table.setdefault(cxx, (found.group(1),
                                   "{0}:{1}".format(os.path.basename(source), number)))
    _TEMPLATES[sdk.root] = table
    return table


def cpp_vectors(sdk):
    """``{c++ name: (element, parent, base where, own where)}`` -- SDK vectors.

    Two spellings, and a name may be neither: ``typedef qvector<T> name;``
    (``kernwin.hpp:3398``) and ``struct name : public qvector<T> {};``
    (``typeinf.hpp:5598``), plus the one-hop derivation a class of the SDK
    makes of such a struct -- ``udt_type_data_t : public udtmembervec_t``
    (``typeinf.hpp:5600``) -- which keeps both lines so the sentence can cite
    the derivation and the vector separately.

    Read one line at a time and one hop deep, which is what the SDK's own
    spellings are: a declaration broken over two lines, or a vector reached
    through two structs, is not found.  A missing entry costs a settlement, not
    a wrong one -- the member still has to be in the Python API list, under the
    module's own class, before a row is settled.
    """
    if sdk.root in _VECTORS:
        return _VECTORS[sdk.root]
    direct, parents = {}, {}
    for base, _dirs, files in os.walk(sdk.include):
        for name in sorted(files):
            if not name.endswith(".hpp"):
                continue
            path = os.path.join(base, name)
            for number, line in enumerate(sdk.lines(path) or [], 1):
                where = "{0}:{1}".format(name, number)
                found = re.search(r"typedef\s+qvector<\s*(\w+)\s*>\s+(\w+)\s*;", line)
                if found:
                    direct.setdefault(found.group(2), (found.group(1), None, where, None))
                    continue
                found = re.search(r"^\s*(?:struct|class)\s+(\w+)\s*(?:final\s*)?:"
                                  r"\s*public\s+qvector<\s*(\w+)\s*>", line)
                if found:
                    direct.setdefault(found.group(1), (found.group(2), None, where, None))
                    continue
                found = re.search(r"^\s*(?:struct|class)\s+(\w+)\s*(?:final\s*)?:"
                                  r"\s*public\s+(\w+)\b", line)
                if found:
                    parents.setdefault(found.group(1), (found.group(2), where))
    for name, (parent, own) in parents.items():
        if name in direct or parent not in direct:
            continue
        element, _parent_of_parent, base_where, _own = direct[parent]
        direct[name] = (element, parent, base_where, own)
    _VECTORS[sdk.root] = direct
    return direct


def vector_settlement(sdk, module, owners, leaf, table):
    """``(kind, sentence)`` for a name an SDK `qvector` instantiation has.

    The chain is three of the SDK's own files: the header that says the model's
    class *is* a vector, the `swig/*.i` line that names the instantiation, and
    the Python API list's line for the member.  ``__iter__`` is the one member
    that list does not spell out -- Python iterates an object that has
    ``__getitem__`` by index -- so that case says so rather than pretending
    the list has it (round 249).
    """
    vectors = cpp_vectors(sdk)
    templates = swig_templates(sdk)
    for owner in owners:
        if owner not in vectors:
            continue
        element, parent, base_where, own_where = vectors[owner]
        if parent is None:
            derived = "the SDK's `{0}` is a `qvector<{1}>` (`{2}`)".format(
                owner, element, base_where)
        else:
            derived = ("the SDK's `{0}` derives from `{1}` (`{2}`), which is a"
                       " `qvector<{3}>` (`{4}`)").format(owner, parent, own_where,
                                                         element, base_where)
        if "qvector<" + element + ">" not in templates:
            continue
        python, swig = templates["qvector<" + element + ">"]
        prefix = module + "." + python
        found = table.get(prefix + "." + leaf)
        if found is not None:
            return ("vector",
                    "{0}, the SDK exposes that instantiation as `{1}` (`{2}`), and"
                    " its own list of the Python API has `{1}.{3}`"
                    " (`api_contents.brief:{4}`)"
                    .format(derived, python, swig, leaf, found))
        if leaf != "__iter__":
            continue
        index = table.get(prefix + ".__getitem__")
        length = table.get(prefix + ".__len__")
        if index is None or length is None:
            continue
        return ("vector",
                "{0}, the SDK exposes that instantiation as `{1}` (`{2}`), and its"
                " own list gives `{1}.__getitem__` (`api_contents.brief:{3}`) and"
                " `{1}.__len__` (`api_contents.brief:{4}`) and spells no"
                " `__iter__` -- Python iterates an object with `__getitem__` by"
                " index, which is what the model's `__iter__` does"
                .format(derived, python, swig, index, length))
    return None


def where_parts(where):
    """``(module, class)`` -- what the row's ``where`` names, line number off."""
    where = re.sub(r":\d+$", "", where)
    if ".py." in where:
        module, owner = where.split(".py.", 1)
        return module, owner
    return (where[:-3] if where.endswith(".py") else where), None


def contents_settlement(sdk):
    """``{name: (kind, sentence)}`` -- the unknown names the SDK names after all.

    Five ways, and the kind says which one it is, because "the SDK knows this
    name" means something different in each: ``own``, the API contents lists it
    on the class the model has it in; ``base``, on the public base a private
    class of the model implements; ``elsewhere``, on another class of the same
    module and *not* on that base, which is how the model's own spelling of a
    name the SDK has elsewhere reads; ``uses``, the SDK's own Python uses the
    class the way the model does; ``vector``, the class is an SDK `qvector`
    whose instantiation the SDK's list spells the member out for (round 249).
    """
    cached = getattr(sdk, "_contents_settlement", None)
    if cached is not None:
        return cached
    table = api_contents(sdk)
    if sdk.lines(sdk.path(API_CONTENTS)) is None:
        #: a tree with no list in it at all settles nothing, and the walk behind
        #: the rows is expensive enough not to run for an answer that is "none";
        #: an *empty* list is a tree whose list is empty, and the SDK's own use
        #: of a class still settles a dunder there
        sdk._contents_settlement = {}
        return {}
    bases = model_bases()
    settled = {}
    for bucket, name, where, _why in _base_unknown_rows(sdk):
        if bucket != "callable":
            continue
        parts = name.split(".")
        leaf = parts[-1]
        module, owner = where_parts(where)
        owners = [one for one in (owner, parts[-2] if len(parts) > 2 else None) if one]
        key, kind = None, None
        for one in owners:
            if "%s.%s.%s" % (module, one, leaf) in table:
                key, kind = "%s.%s.%s" % (module, one, leaf), "own"
                break
        if key is None and "%s.%s" % (module, leaf) in table:
            key, kind = "%s.%s" % (module, leaf), "own"
        if key is None:
            for one in owners:
                for base in bases.get(one, []):
                    if "%s.%s.%s" % (module, base, leaf) in table:
                        key, kind = "%s.%s.%s" % (module, base, leaf), "base"
                        break
                if key is not None:
                    break
        if key is not None:
            settled[name] = (kind, "the SDK's own API contents lists `%s`"
                                   " (`api_contents.brief:%d`)" % (key, table[key]))
            continue
        #: the name is on another class of the module and not on the base a
        #: private class of the model implements: the SDK names it, this class
        #: is the model's own spelling of it (``_StdDirtree.get_name``)
        elsewhere = None
        for one in ([] if leaf.startswith("__") else owners):
            if not one.startswith("_"):
                continue
            for base in bases.get(one, []):
                for dotted, line in table.items():
                    bits = dotted.split(".")
                    if (len(bits) == 3 and bits[0] == module and bits[2] == leaf
                            and bits[1] != base):
                        elsewhere = (dotted, line, base)
                        break
                if elsewhere:
                    break
            if elsewhere:
                break
        if elsewhere:
            settled[name] = ("elsewhere",
                             "the SDK's own API contents lists `%s`"
                             " (`api_contents.brief:%d`), and the base this one"
                             " implements, `%s`, has no such name"
                             % (elsewhere[0], elsewhere[1], elsewhere[2]))
            continue
        #: a use site is the narrowest evidence there is, so it goes first: one
        #: variable of the class, used the one way, in the SDK's own code
        how = {"__iter__": "for", "__len__": "len", "__getitem__": "index"}.get(leaf)
        if how and len(parts) > 2:
            found = sdk_uses(sdk, parts[-2], how)
            if found:
                settled[name] = ("uses", "the SDK's own code uses one the way the"
                                         " model does (`{0}:{1}`)".format(*found))
                continue
        vector = vector_settlement(sdk, module, owners, leaf, table)
        if vector:
            settled[name] = vector
            continue
    sdk._contents_settlement = settled
    return settled


def _base_unknown_rows(sdk):
    """``[(bucket, name, where, why)]`` -- the three lists, before the settlement."""
    cached = getattr(sdk, "_unknown_rows_base", None)
    if cached is not None:
        return cached
    callables, surface, constants = {}, {}, {}
    _quiet(check_signatures, sdk, callables)
    _quiet(check_surface, sdk, surface)
    _quiet(check_constants, sdk, constants)
    rows = []
    for key, where, kind in callables.get("unknown", []):
        if kind == "own":
            rule, why = own_callable(key)
            why = why if rule else "the model's own, and no rule explains it"
        elif kind == "protocol":
            why = ("a Python protocol method (``__x__``): the language spells the "
                   "name, and the SDK states no signature for it")
        elif kind == "elsewhere":
            #: not "in another module": `dirspec_t::get_name()` is the same
            #: header and another class, and the row says which class it is
            why = "the SDK documents this name, for another class of that module"
        elif kind == "listed":
            why = ("the SDK's export list has it, and no header or Python file "
                   "gives it a signature")
        else:
            why = "NOT CLASSIFIED"
        rows.append(("callable", key, where, why))
    for name, (module, owner), (rule, why) in surface.get("missing", []):
        site = (module + ".py" if module else "?") + (("." + owner.rstrip(".")) if owner else "")
        rows.append(("surface", name, site, why if rule else "NOT ACCOUNTED FOR"))
    for name, where, why in constants.get("unknown", []):
        rows.append(("constant", name, where, why))
    sdk._unknown_rows_base = rows
    return rows


def settled_reason(sentence, why):
    """The row's reason when the SDK's own list has the name where the model does.

    What leaves the name on the list is the missing signature, not the missing
    name, so the reason says the one and drops the clause the settlement has
    just answered -- including, for one row, a clause that was wrong (round
    249).
    """
    lead = ("a Python protocol method (``__x__``), which the language spells: "
            if why.startswith("a Python protocol method") else "")
    return (lead + sentence + "; it stays on the list because the SDK states no"
            " signature for it")


def unknown_rows(sdk):
    """``[(bucket, name, where, why)]`` -- every name the SDK does not settle.

    Remembered on the sdk like the header index is: the three checks it gathers
    read the same tree, and `all` runs them twice -- once on their own, once for
    this table (round 231).  Round 248 put one more sentence in a row's reason
    when the SDK's own API contents -- or its own use of the class -- names the
    name the three checks could not: `UI_Hooks.hook()`, the `qvector`'s
    `size()`, the `dirtree_t` methods a private class of the model implements.
    Round 249 then found that a sentence *appended* to a reason can contradict
    it, so a row whose class the SDK's own list names is rewritten rather than
    extended: it says what settled the name, then what leaves it on the list.
    """
    cached = getattr(sdk, "_unknown_rows", None)
    if cached is not None:
        return cached
    settled = contents_settlement(sdk)
    rows = []
    for bucket, name, where, why in _base_unknown_rows(sdk):
        note = settled.get(name)
        if note and (note[0] == "own" or (
                note[0] == "vector" and why.startswith("a Python protocol"))):
            #: the three checks' reason is the part to correct here, not to
            #: append to: `chooser_row_info_vec_t.clear` was "documented for
            #: another class of that module" until the API contents showed the
            #: class itself, and the two halves cannot stand together
            why = settled_reason(note[1], why)
        elif note:
            why = why + "; " + note[1]
        rows.append((bucket, name, where, why))
    sdk._unknown_rows = rows
    return rows


def unknown_table(sdk):
    """The markdown rows of the table, one per name."""
    rows = ["| The name | Kind | Where the model has it |"
            " Why it is still unknown, and what the SDK names all the same |",
            "| --- | --- | --- | --- |"]
    for bucket, name, where, why in sorted(unknown_rows(sdk),
                                           key=lambda row: (row[0], row[1])):
        # ``ida_bytes.py:47`` would be a *citation* to the citation walk, and a
        # generated table of 174 rows must not pass itself off as 174 claims
        # somebody made by hand: the line is written out in words instead.
        match = re.match(r"^(.*\.py):(\d+)$", where)
        place = "`%s` line %s" % (match.group(1), match.group(2)) if match else where
        rows.append("| `%s` | %s | %s | %s |"
                    % (name, bucket, place.replace("|", "\\|"),
                       why.replace("|", "\\|").replace("\n", " ")))
    return rows


def documented_unknowns(path=None):
    """The table already in the document, or ``(None, 0)`` if there is none."""
    path = path or UNKNOWNS_DOC
    lines = read_text(path).split("\n")
    for index, line in enumerate(lines):
        if not line.startswith(UNKNOWNS_BEGIN):
            continue
        body = []
        for offset in range(index + 1, len(lines)):
            if lines[offset].startswith(UNKNOWNS_END):
                return body, index + 1
            body.append(lines[offset])
        return None, 0
    return None, 0


def write_documented_unknowns(fresh, path=None):
    """Replace the table between the markers with ``fresh``."""
    path = path or UNKNOWNS_DOC
    lines = read_text(path).split("\n")
    for index, line in enumerate(lines):
        if not line.startswith(UNKNOWNS_BEGIN):
            continue
        end = next((offset for offset in range(index + 1, len(lines))
                    if lines[offset].startswith(UNKNOWNS_END)), None)
        if end is None:
            raise ValueError("`%s` has a `%s` with no `%s`"
                             % (os.path.relpath(path, REPO), UNKNOWNS_BEGIN,
                                UNKNOWNS_END))
        new = lines[:index + 1] + [""] + fresh + [""] + lines[end:]
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(new))
        return
    raise ValueError("`%s` has no `%s`" % (os.path.relpath(path, REPO), UNKNOWNS_BEGIN))


#: What a name nothing settles *is*, in the order the rules are asked.  Seven
#: kinds of thing, and a name none of them claims is a defect -- the printed
#: line says how many, and the number is held at zero (round 250).
NOTHING_KINDS = ("a `MOCK_` knob of the model",
                 "a Python protocol method",
                 "a private name of the model",
                 "a member of a class the model defines",
                 "a module of the model",
                 "a class the model defines",
                 "a function of the model",
                 "a record the model keeps for the tests",
                 "a constant the model owns")

#: the model's own syntax tree, read once: `nothing_kinds` asks it per row
_MODEL_SHAPE = {}


def model_shape():
    """``({module: {name: kind}}, {class: set of names})`` -- the mock itself.

    Read from `tests/mock_ida/` rather than from the names: a class, a
    function, a record (a dict or a list at module level -- what the tests read
    back after a run) or a constant.  The members of a class are the names in
    its body, a method or a field alike.
    """
    if "shape" in _MODEL_SHAPE:
        return _MODEL_SHAPE["shape"]
    kinds, members = {}, {}
    for source in mock_sources():
        module = os.path.basename(source)[:-3]
        table = {}
        for node in ast.parse(read_text(source)).body:
            if isinstance(node, ast.ClassDef):
                table[node.name] = "class"
                names = set()
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        names.add(item.name)
                    elif isinstance(item, ast.Assign):
                        names.update(target.id for target in item.targets
                                     if isinstance(target, ast.Name))
                members[node.name] = names
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                table[node.name] = "function"
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if not isinstance(target, ast.Name):
                        continue
                    value = node.value
                    if isinstance(value, (ast.Dict, ast.List, ast.DictComp,
                                          ast.ListComp)):
                        table[target.id] = "record"
                    elif (isinstance(value, ast.Call)
                          and getattr(value.func, "id", "") in ("dict", "list", "set")):
                        table[target.id] = "record"
                    else:
                        table[target.id] = "constant"
        kinds[module] = table
    _MODEL_SHAPE["shape"] = (kinds, members)
    return _MODEL_SHAPE["shape"]


#: a kind to the words `nothing_kinds` gives it, so the two cannot drift
_KIND_OF_DEFINITION = {"class": NOTHING_KINDS[5], "function": NOTHING_KINDS[6],
                       "record": NOTHING_KINDS[7], "constant": NOTHING_KINDS[8]}


def nothing_kinds(rows):
    """``{kind: [names]}`` -- the composition of the rows nothing settles.

    "In nothing" is 137 names wide, and until round 250 the document said only
    that they were "the model's own private helpers, its own records and knobs,
    its own database" -- four words for seven kinds of thing.  A row is
    classified by the rule that produced it (a `MOCK_` knob, a protocol dunder,
    a leading underscore, a member of the model's own class) and then by what
    the model's syntax says the name itself is.
    """
    kinds, members = model_shape()
    table = {}
    for _bucket, name, where, _why in rows:
        module, owner = where_parts(where)
        parts = name.split(".")
        leaf = parts[-1]
        owner = owner or (parts[-2] if len(parts) > 2 else None)
        if "MOCK_" in name:
            kind = NOTHING_KINDS[0]
        elif leaf.startswith("__") and leaf.endswith("__"):
            kind = NOTHING_KINDS[1]
        elif leaf.startswith("_"):
            kind = NOTHING_KINDS[2]
        elif owner and kinds.get(module, {}).get(owner) == "class":
            kind = NOTHING_KINDS[3]
        elif leaf in members.get(owner or "", ()):
            kind = NOTHING_KINDS[3]
        elif os.path.isfile(os.path.join(REPO, "tests", "mock_ida", leaf + ".py")):
            #: the name is a *file* of the model, which `surface` counts as a
            #: module: `structstore` is the mock's store, not an IDA module
            kind = NOTHING_KINDS[4]
        else:
            kind = _KIND_OF_DEFINITION.get(kinds.get(module, {}).get(leaf),
                                           "NOT ACCOUNTED FOR")
        table.setdefault(kind, []).append(name)
    return table


#: §13 of `docs/inventory.md` states in two hand-written tables what the two
#: lines `unknowns` prints say: the five ways the SDK names a name the model has,
#: and the nine kinds of thing "in nothing" is made of.  §9, §10 and §12's tables
#: are written by `--update`; these two are not, and nothing compared them with
#: the lines until round 253 -- which is how the composition table could have
#: said 20 members of the model's own classes while the line said something else.
CONTENTS_HEAD = "| How the SDK names it | How many | What it says |"
NOTHING_HEAD = "| What the name is | How many | One of them |"
#: one row of either table: the phrase, the count in bold, then the explanation
TABLE_ROW = re.compile(r"^\| ([^|]+) \| \*\*(\d+)\*\* \|")
#: the words each contents kind is written with in the document, which phrases
#: some of them its own way ("by the SDK's own code using the class as the model
#: does" is what the line calls ``uses``)
CONTENTS_MARK = {
    "own": "on the class the model has it in",
    "base": "on the public base of a private class",
    "elsewhere": "on another class of the module",
    "vector": "on the `qvector` instantiation",
    "uses": "own code using",
}


def documented_table(text, head):
    """``[(phrase, count)]`` -- the rows of the table under ``head``, or ``[]``."""
    if head not in text:
        return []
    block = text[text.index(head):].split("\n\n")[0]
    rows = []
    for line in block.split("\n"):
        match = TABLE_ROW.match(line)
        if match:
            rows.append((match.group(1).strip(), int(match.group(2))))
    return rows


def contents_table_problems(text, kinds, composition):
    """``[(where, the document's number, the line's number)]`` -- §13's drift.

    ``kinds`` is the ``Counter`` of ``contents_settlement()``'s kinds and
    ``composition`` the ``{kind: [names]}`` of ``nothing_kinds()``.  A row the
    document does not have is a row nothing compares any more, so it is a
    problem too, and it says so with ``None`` for the document's number.
    """
    problems = []
    contents = documented_table(text, CONTENTS_HEAD)
    for kind, mark in CONTENTS_MARK.items():
        rows = [count for phrase, count in contents if mark in phrase]
        if len(rows) != 1:
            problems.append(("contents " + kind, None, kinds.get(kind, 0)))
        elif rows[0] != kinds.get(kind, 0):
            problems.append(("contents " + kind, rows[0], kinds.get(kind, 0)))
    nothing = documented_table(text, NOTHING_HEAD)
    for kind in NOTHING_KINDS:
        rows = [count for phrase, count in nothing if phrase == kind]
        wanted = len(composition.get(kind, []))
        if len(rows) != 1:
            problems.append((kind, None, wanted))
        elif rows[0] != wanted:
            problems.append((kind, rows[0], wanted))
    return problems


def check_contents_tables(sdk, path=None, verbose=False):
    """Does §13's prose state the numbers the two lines print?  0 or 1."""
    text = read_text(path or UNKNOWNS_DOC)
    if CONTENTS_HEAD not in text and NOTHING_HEAD not in text:
        #: a document with no §13 has no table for a line to be compared with --
        #: the caller may be a test that only has the block of names.  A document
        #: that has one of the two tables must have both, and that is a problem.
        return 0
    settled = contents_settlement(sdk)
    kinds = collections.Counter(kind for kind, _sentence in settled.values())
    left = [row for row in unknown_rows(sdk) if row[1] not in settled]
    problems = contents_table_problems(text, kinds, nothing_kinds(left))
    for where, theirs, line in problems:
        if theirs is None:
            print("  ! the document has no row for %s (§13); the line says %d"
                  % (where, line))
        else:
            print("  ! §13 says %d for %s, the line says %d" % (theirs, where, line))
    #: no ``contents:`` prefix -- `counts` compares every line with that prefix
    #: against the block in the API check, and this line is about §13 of the
    #: inventory, not about that document
    print("§13: the two tables quote the numbers the lines print: %d rows, %d "
          "with a number they do not"
          % (len(CONTENTS_MARK) + len(NOTHING_KINDS), len(problems)))
    if verbose:
        print("      contents: {}".format(", ".join(
            "{} {}".format(kind, kinds.get(kind, 0)) for kind in CONTENTS_MARK)))
        composition = nothing_kinds(left)
        print("      in nothing: {}".format(", ".join(
            "{} {}".format(len(composition.get(kind, [])), kind)
            for kind in NOTHING_KINDS)))
    return 1 if problems else 0


def check_unknowns(sdk, verbose=False, update=False, path=None):
    """Print, and hold, the one list of everything still unknown.

    The summary line is a `counts` line like the others; the table is checked
    against a fresh walk of the three checks, so a name that stops being
    unknown -- or one that becomes unknown -- turns this red until the table is
    rewritten with ``--update``.
    """
    rows = unknown_table(sdk)
    fresh = rows[2:]
    buckets = collections.Counter(row.split("|")[2].strip() for row in fresh)
    print("unknowns: %d names this comparison cannot settle -- %d callables, %d "
          "surface names, %d constants -- each with the reason it is still "
          "unknown, and 0 without one"
          % (len(fresh), buckets["callable"], buckets["surface"],
             buckets["constant"]))
    settled = contents_settlement(sdk)
    kinds = collections.Counter(kind for kind, _sentence in settled.values())
    print("contents: {0} of the {1} are in the SDK's own API contents or in its"
          " own use of the class -- {2} on the class the model has it in, {3} on"
          " the public base of a private class, {4} on another class of the"
          " module and not on that base, {5} on the `qvector` instantiation an"
          " SDK class derives from, {6} its own code uses -- and {7} are in"
          " nothing".format(len(settled), len(fresh), kinds["own"], kinds["base"],
                            kinds["elsewhere"], kinds["vector"], kinds["uses"],
                            len(fresh) - len(settled)))
    left = [row for row in unknown_rows(sdk) if row[1] not in settled]
    composition = nothing_kinds(left)
    print("in nothing: {0} names -- {1}, and {2} not accounted for".format(
        len(left),
        ", ".join("{0} {1}".format(len(composition.get(kind, [])), kind)
                  for kind in NOTHING_KINDS),
        len(composition.get("NOT ACCOUNTED FOR", []))))
    documented, _line = documented_unknowns(path)
    if update:
        write_documented_unknowns(rows, path)
        # no ``unknowns:`` prefix: this line is a notice, not a summary, and
        # `counts` compares every prefixed line with the documentation's block
        print("rewrote %d rows of the unknown names in %s"
              % (len(fresh), os.path.relpath(path or UNKNOWNS_DOC, REPO)))
        return 0
    if documented is None:
        print("  ! the document has no `%s` block" % UNKNOWNS_BEGIN)
        return 1
    status = 0
    table = [line for line in documented if line.startswith("|")]
    if len(table) - 2 != len(fresh):
        print("  ! the document's table has %d names, the checks say %d"
              % (max(len(table) - 2, 0), len(fresh)))
        status = 1
    for want in fresh:
        if want not in table:
            print("  ! the document does not have: " + want)
            status = 1
    for have in table[2:]:
        if have not in fresh:
            print("  ! the document has a row the checks do not: " + have)
            status = 1
    if verbose:
        for row in fresh:
            print("  " + row)
    if check_contents_tables(sdk, path, verbose):
        status = 1
    return status


def _runners(update=False):
    """Every check, with the same ``(sdk, verbose)`` signature.

    ``update`` reaches `unknowns`, the one check with a table to rewrite.
    """
    return (
        ("arguments", lambda sdk, v: check_arguments(sdk, v)),
        ("calls", lambda sdk, v: check_calls(sdk, v)),
        ("surface", lambda sdk, v: check_surface(sdk, v)),
        ("constants", lambda sdk, v: check_constants(sdk)),
        ("coverage", lambda sdk, v: check_coverage(sdk, v)),
        ("answers", lambda sdk, v: check_answers(sdk, v)),
        ("signatures", lambda sdk, v: check_signatures(sdk, v)),
        ("citations", lambda sdk, v: check_citations(sdk, v)),
        ("form", lambda sdk, v: check_form(sdk, v)),
        ("controls", lambda sdk, v: check_controls(sdk, v)),
        ("overrides", lambda sdk, v: check_overrides(sdk, v)),
        ("unknowns", lambda sdk, v: check_unknowns(sdk, v, update)),
    )


def run_check(runner, sdk, verbose, sink):
    """Run one check, print what it prints, and keep its summary line in ``sink``."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        status = runner(sdk, verbose)
    text = buffer.getvalue()
    sys.stdout.write(text)
    sink.extend(line for line in text.splitlines() if SUMMARY.match(line))
    return status


def documented_counts(path=None):
    """The summary block of the documentation: its lines and where it starts.

    ``(None, 0)`` when the file has no block -- the caller reports that as a
    failure, because a check that silently stops running is worse than one that
    is red.
    """
    path = path or COUNT_DOC
    lines = read_text(path).split("\n")
    for index, line in enumerate(lines):
        if not line.startswith(COUNTS_BEGIN):
            continue
        body = []
        for offset in range(index + 1, len(lines)):
            if lines[offset].startswith(COUNTS_END):
                return body, index + 1
            if lines[offset].startswith("```"):
                continue
            body.append(lines[offset])
        return None, 0
    return None, 0


def write_documented_counts(fresh, path=None):
    """Replace the block in the documentation with ``fresh``."""
    path = path or COUNT_DOC
    lines = read_text(path).split("\n")
    out, index, inside = [], 0, False
    while index < len(lines):
        line = lines[index]
        if line.startswith(COUNTS_BEGIN) and not inside:
            for offset in range(index + 1, len(lines)):
                if lines[offset].startswith(COUNTS_END):
                    break
            else:
                raise ValueError("`%s` has a `%s` with no `%s`"
                                 % (os.path.relpath(path, REPO), COUNTS_BEGIN,
                                    COUNTS_END))
            out.append(line)
            out.append("```text")
            out.extend(fresh)
            out.append("```")
            inside = True
            index += 1
            while index < len(lines) and not lines[index].startswith(COUNTS_END):
                index += 1
            continue
        out.append(line)
        index += 1
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(out))
    return path


#: README's summary of the file: "the 34 things that comparison fixed"
README_CLAIM = re.compile(r"the (\d+) things that comparison fixed")
#: the numbered sections of the file: "35. **...**"
DOC_ENTRY = re.compile(r"(?m)^(\d+)\. \*\*")


def documented_entries(path=None):
    """How many numbered sections the file has -- the number README quotes."""
    path = path or COUNT_DOC
    text = read_text(path)
    return [int(number) for number in DOC_ENTRY.findall(text)]


def readme_claim(path=None):
    """The number README says the comparison fixed, or None."""
    path = path or os.path.join(REPO, "README.md")
    match = README_CLAIM.search(read_text(path))
    return int(match.group(1)) if match else None


#: The rows of §1 that quote the numbers of a check in prose.  The block below
#: them is compared line by line; these rows were not compared with anything
#: until round 90, and by then the `calls` row still said 253 call sites where
#: the check printed 261, and the `citations` row 624 where it printed 817.
PROSE_ROWS = ("calls", "surface", "constants", "signatures", "arguments",
              "coverage", "citations", "unknowns")


def prose_figures(fresh, row):
    """The numbers a check printed for `row`, in the order they appear.

    Only the check's own summary lines count (a continuation line lists names
    and line numbers, which are not figures of the check), and a version is not
    a figure either -- `9.5`, `§4.31` -- so a number with a dot beside it is
    skipped.
    """
    figures = []
    for line in fresh:
        if not line.startswith(row + ":"):
            continue
        for token in re.findall(r"(?<![\w.])(\d+)(?![\w.])", line):
            if token not in figures:
                figures.append(token)
    return figures


def check_prose(fresh, path, verbose=False):
    """Does the table above the block quote the numbers the checks print?

    A figure that appears in one of them and not in its row is a row that goes
    stale silently, which is what §1 did for four rounds.
    """
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
    rows = {}
    for line in lines:
        match = re.match(r"\| `([a-z]+)` \|", line)
        if match and match.group(1) in PROSE_ROWS:
            rows.setdefault(match.group(1), line)
    problems = []
    for row in PROSE_ROWS:
        text = rows.get(row)
        if text is None:
            continue
        missing = [figure for figure in prose_figures(fresh, row)
                   if not re.search(r"(?<![\d.])%s(?![\d.])" % figure, text)]
        if missing:
            problems.append((row, missing))
    print("counts: the prose column quotes the numbers: %d rows, %d with a "
          "figure the check does not print" % (len(rows), len(problems)))
    for row, missing in problems:
        print("  ! the `%s` row does not quote %s" % (row, ", ".join(missing)))
        if verbose:
            print("      the check prints: %s"
                  % ", ".join(prose_figures(fresh, row)))
    return 1 if problems else 0


#: How big the Python layer's deprecation table is, as three places write it
#: down: §4.180 of the document ("At the pinned SDK the table is **134** names"),
#: the comment above `python_deprecations()` ("At the pinned SDK 134 names are
#: rewritten that way") and the line the `calls` check prints ("rewrites 134
#: names of the SDK").  The comment's sentence is wrapped over two lines, so a
#: grep for the phrase does not find it, and nothing compared the three: the
#: comment said 125 while the other two said 134, from round 230 to round 251.
PINNED_TABLE = re.compile("the pinned SDK(?: the table is )? *[*]{0,2}([0-9]+)[*]{0,2} names")
#: the same number as the `calls` check prints it
TABLE_PRINTED = re.compile("rewrites ([0-9]+) names")
#: a comment line's ``#:`` marker, removed before the sentence is read: the
#: marker sits *between* the words of a wrapped sentence, so "At the" and
#: "pinned SDK ..." are two lines of one sentence and a search for either alone
#: finds the second line as "the #: pinned SDK ...".
COMMENT_MARK = re.compile("(?m)^ *#: ?")


def flat_text(text):
    """The text as one line: comment markers and the wrapping taken out."""
    return re.sub(r"\s+", " ", COMMENT_MARK.sub("", text))


def pinned_table_figures(path=None, script=None, fresh=()):
    """``{where: figure}`` -- the table's size in each of the three places.

    A place that states no figure is left out, so the caller can tell "the
    sentence was reworded" from "the number disagrees"; a place that states two
    *different* figures is left out as well, because then it says nothing this
    check can compare.
    """
    path = path or COUNT_DOC
    script = script or os.path.join(REPO, "tools", "sdk_check.py")
    figures = {}
    for where, text in (("the section", read_text(path)),
                        ("the comment", read_text(script))):
        found = {int(number) for number in PINNED_TABLE.findall(flat_text(text))}
        if len(found) == 1:
            figures[where] = found.pop()
    for line in fresh:
        found = TABLE_PRINTED.findall(line)
        if found:
            figures["the check"] = int(found[0])
            break
    return figures


def check_pinned_table(fresh, path=None, script=None, verbose=False):
    """Do the three places that state the table's size state the same number?"""
    figures = pinned_table_figures(path, script, fresh)
    wanted = ("the section", "the comment", "the check")
    missing = [where for where in wanted if where not in figures]
    if missing:
        print("counts: the Python layer's table: {} states no single figure -- "
              "the sentence was reworded, and this check reads the sentence"
              .format(" and ".join(missing)))
        return 1
    if len(set(figures.values())) != 1:
        print("counts: the Python layer's table: the three places disagree -- {}"
              .format(", ".join("{} says {}".format(where, figures[where])
                                for where in wanted)))
        return 1
    print("counts: the Python layer's table is {} names, and the section, the "
          "comment and the check agree".format(figures[wanted[0]]))
    if verbose:
        print("      §4.180 of the document, the comment above "
              "`python_deprecations()` and the `calls` line all say {}"
              .format(figures[wanted[0]]))
    return 0


def check_counts(fresh, verbose=False, update=False, path=None, readme=None,
                 pinned=True):
    """Compare what the checks print with the block the documentation quotes."""
    path = path or COUNT_DOC
    documented, first = documented_counts(path)
    if update:
        try:
            path = write_documented_counts(fresh, path)
        except ValueError as problem:
            print("counts: %s" % problem)
            return 1
        print("counts: rewrote %d summary lines in %s"
              % (len(fresh), os.path.relpath(path, REPO)))
        return 0
    if documented is None:
        print("counts: no `%s` block in %s -- the documentation has no copy of "
              "what the checks print" % (COUNTS_BEGIN, os.path.relpath(path, REPO)))
        return 1
    stale = [(number, old, new)
             for number, (old, new) in enumerate(
                 itertools.zip_longest(documented, fresh), first + 2)
             if old != new]
    print("counts: %d summary lines in %s, %d agree, %d stale"
          % (len(fresh), os.path.relpath(path, REPO),
             len(fresh) - len(stale), len(stale)))
    for number, old, new in stale:
        print("  ! %s:%d" % (os.path.relpath(path, REPO), number))
        print("      the doc:    %s" % (old if old is not None else "(no such line)"))
        print("      the script: %s" % (new if new is not None else "(no such line)"))
    if stale and verbose:
        print("  run `sdk_check.py --sdk <sdk>/src counts --update` to rewrite the block")
    # A number in README that nothing compares is a number that goes stale: it
    # said 34 while the file had 36 sections (round 76).  `readme=False` skips
    # this, for a caller that only has a block to compare.
    if readme is not False:
        entries = documented_entries(path)
        claim = readme_claim(readme)
        gaps = [number for index, number in enumerate(entries, 1) if number != index]
        print("counts: the file has %d numbered sections, README says %s"
              % (len(entries), claim if claim is not None else "(nothing)"))
        if gaps:
            print("  ! the numbered sections are not 1..n: %s"
                  % ", ".join(map(str, gaps)))
            return 1
        if claim != len(entries):
            print("  ! README says %s, the file has %d numbered sections"
                  % (claim, len(entries)))
            return 1
    if check_prose(fresh, path, verbose):
        return 1
    # The summary block is not the only place a number is written down: §4.180
    # states the Python layer's table in prose, and the comment above the reader
    # restates it.  Both are compared with the line the check prints.
    if pinned and check_pinned_table(fresh, path, verbose=verbose):
        return 1
    return 1 if stale else 0


#: the workflow that fetches the SDK, and the line of it that pins the commit
WORKFLOW = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(
    __file__))), ".github", "workflows", "sdk.yml")
PIN = re.compile(r"IDA_SDK_COMMIT:\s*([0-9a-f]{7,40})")


def pinned_commit(path=None):
    """The commit the workflow fetches, or ``""`` when there is no workflow."""
    try:
        with open(path or WORKFLOW, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return ""
    match = PIN.search(text)
    return match.group(1) if match else ""


def checkout_commit(sdk):
    """The commit of the checkout ``sdk`` points into, or ``""``.

    ``git -C <the checkout> rev-parse --short=7 HEAD``: an SDK unpacked from an
    archive has no ``.git`` and answers nothing.  This exists because the two
    numbers a run prints are the *pinned* commit's and another checkout answers
    others -- round 266 compared against the branch head by mistake, and every
    citation number in the document came out one short of what the job that
    runs on a push says.
    """
    root = os.path.dirname(os.path.abspath(sdk.rstrip("/")))
    try:
        done = subprocess.run(["git", "-C", root, "rev-parse", "--short=7", "HEAD"],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def checkout_line(sdk):
    """``sdk: ...`` -- which commit this run is against, and the one it must be."""
    pin = pinned_commit()
    here = checkout_commit(sdk)
    pin = pin[:7] if pin else ""
    if not pin:
        return "sdk: the workflow pins no commit, so this run is against %s" % (
            here or "a checkout with no git history")
    if not here:
        return "sdk: the checkout has no git history; the workflow pins %s" % pin
    if here != pin:
        return ("sdk: the checkout is %s and the workflow pins %s -- the numbers "
                "below are not the ones a push prints" % (here, pin))
    return "sdk: the checkout is %s, the commit the workflow pins" % here



def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sdk", required=True,
                        help="the src/ directory of an ida-sdk checkout (commit 04c0a98)")
    parser.add_argument("check", nargs="?", default="all",
                        choices=("all", "arguments", "calls", "surface", "constants",
                                 "coverage", "signatures", "citations", "form",
                                 "controls", "answers", "overrides", "counts",
                                 "unknowns"))
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--update", action="store_true",
                        help="with `counts`: rewrite the documentation's block")
    args = parser.parse_args(argv)
    if not os.path.isdir(os.path.join(args.sdk, "include")):
        parser.error("%s does not look like the SDK's src/ directory" % args.sdk)
    sdk = Sdk(args.sdk)
    status = 0
    # which commit this is: a warning line, and never a silent one -- a run
    # against another SDK answers other numbers, which is what `counts` fails on
    print(checkout_line(args.sdk))
    # `counts` compares the documentation with what the nine checks print, so
    # it has to run them -- which `all` does anyway, hence the shared sink.
    wanted = args.check in ("all", "counts")
    summary = []
    for name, runner in _runners(args.update):
        if wanted or args.check == name:
            status |= run_check(runner, sdk, args.verbose, summary)
    if wanted:
        status |= check_counts(summary, args.verbose, args.update)
    return status


if __name__ == "__main__":
    sys.exit(main())
