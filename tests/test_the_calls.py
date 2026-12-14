"""The two ways a call dies before it runs: its arguments and its placeholders.

Nothing in this repository counts either of them.  `pyflakes` reads names,
`docs/inventory.md` counts what the walks find, and coverage says which lines a
run entered -- but a call with one argument too many sits in a branch no test
enters until the day a user reaches it, and then the plugin dies of a
``TypeError`` in a message that was supposed to explain a failure.  The same is
true of ``"{} {}".format(one_value)``: an ``IndexError`` inside an error path.

Both are decidable from the syntax tree, so both are decided here:

* **the arguments** -- every call of a function this package defines, resolved
  through the same module (a bare name), through ``self.``, through the class of
  a ``Klass.method()``, or through an import of another module of the package,
  is compared with that function's signature: too many positional arguments, a
  required one nobody passes, a keyword the function does not take, or a name
  given twice.  ``@staticmethod`` takes no implicit argument, ``@classmethod``
  takes ``cls``, a plain method takes ``self``, and a plain method called on its
  *class* is handed the instance by the caller.  Round 211 found **3081** such
  calls -- the package, the plugin and the suite -- and none of them wrong.
  Round 213 reads **every** ``.py`` file of the repository and finds **3524**.
* **the placeholders** -- every ``"…".format(…)`` and every ``"…" % (…)`` is
  counted: an automatic ``{}`` or an index ``{2}`` the call does not fill, the
  names of a ``"{name}"`` template no keyword gives, and a ``%s`` the
  right-hand side has no value for.  Round 211 found **614** templates, **574**
  of them countable and all filled, and **40** the walk cannot count -- a
  ``.format(*tuple)``, or a ``%`` whose right-hand side is a name the walk does
  not follow -- each of which it says so about, in ``uncounted()``.

Round 212 added a third walk to the same file: **the names the package asks IDA
for**.  Every `ida_bytes.get_32bit` and every `getattr(ida_typeinf, "TERR_OK",
None)` in the package, the plugin and the suite is compared with the model under
`tests/mock_ida/` -- **277 names over 17 modules, 633 calls, 26 probes** -- and
the model is itself held to the 9.5 SDK by `tools/sdk_check.py`.  A misspelt
name is an `AttributeError` in IDA, and in a `getattr()` probe it is worse: the
fallback is taken on every version for ever and nothing says so.  One name the
model deliberately keeps elsewhere is on `ELSEWHERE` with the reason.

Round 213 found that this third walk had counted its calls without fitting one
of them: the `sources` it was handed held no `ida_*.py`, and the lookup asked
for the module name (`ida_bytes`) where the sources are keyed by file
(`ida_bytes.py`), so all 607 fell out at "no signature to fit" -- and a call
that is counted and skipped reads exactly like a call that was checked.  The
model's own source is read now, a `from ida_bytes import get_32bit` is read as
a function and not as a module, a call written inside `assertRaises` is skipped
by design, and **557 of the 625** IDA calls are fitted against a signature, with
a floor under that number so a regression to counting is a red test.

What is *not* checked, and cannot be from the syntax tree: a call on an object
whose type the walk does not track (``u.get_refs_to()``), a call with ``*args``
or ``**kwargs`` at the site, and a function wrapped by a decorator that changes
its signature (this package uses only ``staticmethod``, ``classmethod`` and
``property``).  The walk skips those and says so; the self-checks below feed it
a source that is wrong in each way and hold that it says so.
"""

import ast
import collections
import glob
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

#: how many templates the placeholder walk cannot count, and why: a `.format()`
#: given a starred tuple, or a `%` whose right-hand side is a name (a tuple the
#: walk does not follow to its assignment).  40 -- 39 of the second kind and one
#: of the first -- and a number that changes when the code does, which is the
#: point of holding it.  Round 254's two are the first kind: the messages that
#: hold README's six numbers to the walk's are printed from a starred tuple,
#: ``.format(*(stated + wanted))``, because six named arguments for a sentence
#: that is one line are worse than the blind spot.
UNCANNOT_COUNT = 92

#: A name a ``getattr()`` probe asks the model for and the model deliberately
#: keeps elsewhere.  The model's ``ida_idaapi`` has no ``IDA_SDK_VERSION``: the
#: real one exports it from ``ida_pro`` (`tests/mock_ida/ida_pro.py:3-4`, after
#: ``pro.h:36``), and `harness.reset_modules()` deletes it from ``ida_idaapi``
#: if a test put it there -- so a probe that asks ``ida_idaapi`` is a probe of
#: something that is *not* there, which is what `tests/test_qtutils.py` uses it
#: for.  Any other name missing from the model is a misspelling.
ELSEWHERE = {
    ("ida_idaapi", "IDA_SDK_VERSION"): "the model keeps it in ida_pro (tests/mock_ida/ida_pro.py:3-4)",
}


def _flat_document():
    """``docs/inventory.md`` with its whitespace flattened, so prose can be found."""
    with open(os.path.join(ROOT, "docs", "inventory.md"), encoding="utf-8") as handle:
        return " ".join(handle.read().split())


#: this file is not read by its own walks: every edit of the text below would
#: move the numbers it quotes, and a gate that counts itself is a gate that has
#: to be edited twice for every change
OWN_FILE = os.path.basename(os.path.abspath(__file__))


def source_paths(root):
    """Every ``.py`` file of this repository, in a stable order.

    Round 213: the three walks read the package, the plugin and ``tests/*.py``
    and stopped there -- ``tools/`` and the model under ``tests/mock_ida/`` were
    read by nothing.  `tools/ida_probe.py` is the file that runs inside IDA and
    nowhere else, and round 189 found a call there that could not run; the model
    is the thing every test's fidelity rests on.  The folder list is the
    directory now, so a fifth folder cannot be forgotten.
    """
    return sorted(path for path in glob.glob(os.path.join(root, "**", "*.py"),
                                             recursive=True)
                  if "__pycache__" not in path
                  and os.path.basename(path) != OWN_FILE)


def _sources(root):
    """``{basename: text}`` for every ``.py`` file of this repository."""
    sources = {}
    for path in source_paths(root):
        name = os.path.basename(path)
        if name in sources:
            #: the walks are keyed by module name, which is the basename: two
            #: files of one name would be one walk of the wrong file
            raise ValueError("two files of this repository are called " + name)
        with open(path, encoding="utf-8") as handle:
            sources[name] = handle.read()
    return sources


def _definitions(tree):
    """``{name: [FunctionDef]}`` of the functions a module defines itself.

    Only the module's own ``def``s: a *method* of a class in the same module is
    not what a bare name calls (`tests/fakepe.py` has both a ``build()`` and a
    method of that name, and reading them as one made round 211's first run
    report 523 calls that could not run, none of them real).
    """
    found = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.setdefault(node.name, []).append(node)
    return found


def _classes(tree):
    """``{class name: {method name: FunctionDef}}``."""
    found = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        found[node.name] = {child.name: child for child in node.body
                            if isinstance(child, (ast.FunctionDef,
                                                  ast.AsyncFunctionDef))}
    return found


def _methods(tree):
    """``{method name: [FunctionDef]}``, whatever class each one sits in."""
    found = {}
    for methods in _classes(tree).values():
        for name, node in methods.items():
            found.setdefault(name, []).append(node)
    return found


def _imports(tree):
    """``{local name: (module basename, attribute or None)}`` of the package."""
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
            base = node.module.split(".")[-1] + ".py"
            for alias in node.names:
                found[alias.asname or alias.name] = (base, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("pyclassinformer."):
                    base = alias.name.split(".")[-1] + ".py"
                    found[alias.asname or alias.name.split(".")[-1]] = (base, None)
    return found


def _decorators(node):
    return {getattr(decorator, "id", None) or getattr(decorator, "attr", None)
            for decorator in node.decorator_list}


def _shape(node, implicit):
    """``(positional, first_default, keyword_only, vararg, kwarg)`` of a def."""
    args = node.args
    positional = list(args.posonlyargs) + list(args.args)
    if implicit and "staticmethod" not in _decorators(node) and positional:
        positional = positional[1:]          # self, or cls
    # the defaults belong to the tail, and the parameter that was dropped never
    # had one, so the count still says which of these have a default
    first_default = max(0, len(positional) - len(args.defaults))
    return (positional, first_default,
            [arg.arg for arg in args.kwonlyargs],
            args.vararg is not None, args.kwarg is not None)


def _fits(call, node, implicit):
    """``None`` when the call fits ``node``, else the sentence saying why not."""
    positional, first_default, keyword_only, vararg, kwarg = _shape(node, implicit)
    names = [arg.arg for arg in positional]
    given = len(call.args)
    keywords = [keyword.arg for keyword in call.keywords]
    if given > len(names) and not vararg:
        return "{} arguments for {}".format(given, len(names))
    twice = [name for name in keywords if name in names[:given]]
    if twice:
        return "given twice: " + ", ".join(twice)
    missing = [names[index] for index in range(given, min(len(names), first_default))
               if names[index] not in keywords]
    if missing and not vararg:
        return "nothing for " + ", ".join(missing)
    #: a keyword may fill any positional parameter the call did not fill by
    #: position, and the keyword-only ones
    taken = names[given:] + keyword_only
    unknown = [name for name in keywords if name not in taken]
    if unknown and not kwarg:
        return "no argument named " + ", ".join(unknown)
    return None


def _candidates(call, module, tables):
    """``[(def node, implicit)]`` this call may reach, or ``None``."""
    tree, definitions, classes, imports, methods = tables[module]
    func = call.func
    if isinstance(func, ast.Name):
        if func.id in definitions:
            return [(node, False) for node in definitions[func.id]
                    if not _decorators(node) & {"classmethod", "property"}]
        if func.id in imports:
            other, attribute = imports[func.id]
            name = attribute or func.id
            if other in tables and name in tables[other][1]:
                return [(node, False) for node in tables[other][1][name]]
        return None
    if not isinstance(func, ast.Attribute):
        return None
    if isinstance(func.value, ast.Name) and func.value.id == "self":
        found = methods.get(func.attr) or definitions.get(func.attr) or []
        return ([(node, "staticmethod" not in _decorators(node)) for node in found]
                or None)
    if isinstance(func.value, ast.Name) and func.value.id in classes:
        method = classes[func.value.id].get(func.attr)
        if method is None:
            return None
        #: a plain method called on its class is handed the instance by the
        #: caller (``ApiCase.setUp(self)``), so nothing is implicit; a
        #: ``@classmethod`` is handed ``cls`` by the descriptor, and a
        #: ``@staticmethod`` is handed nothing
        implicit = "classmethod" in _decorators(method)
        return [(method, implicit)]
    if isinstance(func.value, ast.Name) and func.value.id in imports:
        other, _attribute = imports[func.value.id]
        if other in tables and func.attr in tables[other][1]:
            return [(node, False) for node in tables[other][1][func.attr]]
    return None


def argument_problems(sources):
    """``[(module, line, what)]`` of every call that cannot fit its function."""
    tables = {}
    for module, text in sources.items():
        tree = ast.parse(text)
        tables[module] = (tree, _definitions(tree), _classes(tree),
                          _imports(tree), _methods(tree))
    problems = []
    seen = 0
    for module in sorted(tables):
        tree = tables[module][0]
        for call in [node for node in ast.walk(tree) if isinstance(node, ast.Call)]:
            if any(isinstance(argument, ast.Starred) for argument in call.args):
                continue
            if any(keyword.arg is None for keyword in call.keywords):
                continue
            found = _candidates(call, module, tables)
            if not found:
                continue
            seen += 1
            reasons = [reason for reason in
                       (_fits(call, node, implicit) for node, implicit in found)
                       if reason is not None]
            if len(reasons) == len(found):
                problems.append((module, call.lineno, reasons[0]))
    return problems, seen


def _placeholders(template):
    """``(automatic, highest index, names)`` of a ``str.format`` template."""
    automatic = highest = 0
    names = set()
    index = 0
    while index < len(template):
        if template[index] != "{":
            index += 1
            continue
        if template[index + 1:index + 2] == "{":
            index += 2
            continue
        close = template.find("}", index)
        if close < 0:
            break
        field = re.split(r"[!:.]", template[index + 1:close], 1)[0]
        if field == "":
            automatic += 1
        elif field.isdigit():
            highest = max(highest, int(field) + 1)
        elif field:
            names.add(field.split("[")[0])
        index = close + 1
    return automatic, highest, names


def _percents(template):
    """``(count, names)`` of a ``%`` template."""
    count = 0
    names = set()
    pattern = r"%(\(([^)]*)\))?[-+ #0]*\d*(?:\.\d+)?[sdrfiuxXeEgGc]"
    for match in re.finditer(pattern, template):
        if match.group(2):
            names.add(match.group(2))
        else:
            count += 1
    return count, names


def placeholder_problems(sources):
    """``[(module, line, what)]`` of every template its call cannot fill."""
    return _placeholder_walk(sources)[0]


def uncounted(sources):
    """``[(module, line, why)]`` of every template the walk cannot count."""
    return _placeholder_walk(sources)[1]


def templates(sources):
    """How many templates the walk found, countable or not."""
    return _placeholder_walk(sources)[2]


def _placeholder_walk(sources):
    """``(problems, skipped, templates)`` of the two walks over the templates."""
    problems = []
    skipped = []
    seen = 0
    for module in sorted(sources):
        tree = ast.parse(sources[module])
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "format"
                    and isinstance(node.func.value, ast.Constant)
                    and isinstance(node.func.value.value, str)):
                seen += 1
                if any(isinstance(argument, ast.Starred) for argument in node.args):
                    skipped.append((module, node.lineno, "a starred tuple"))
                    continue
                automatic, highest, names = _placeholders(node.func.value.value)
                given = len(node.args)
                keywords = {keyword.arg for keyword in node.keywords}
                if highest > given or automatic + highest > given:
                    problems.append((module, node.lineno,
                                     "{} placeholders for {} arguments".format(
                                         automatic + highest, given)))
                elif names - keywords and automatic + highest == 0:
                    problems.append((module, node.lineno,
                                     "nothing named " + ", ".join(sorted(names - keywords))))
            elif (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)
                  and isinstance(node.left, ast.Constant)
                  and isinstance(node.left.value, str)):
                seen += 1
                count, names = _percents(node.left.value)
                if names:
                    continue
                right = node.right
                if isinstance(right, (ast.Name, ast.Call)):
                    #: a tuple the walk does not follow to its assignment
                    skipped.append((module, node.lineno, "a name on the right"))
                    continue
                given = len(right.elts) if isinstance(right, ast.Tuple) else 1
                if count != given:
                    problems.append((module, node.lineno,
                                     "{} % placeholders for {} values".format(count, given)))
    return problems, skipped, seen


def _model_names(root):
    """``{module: {name}}`` of what the model under ``tests/mock_ida/`` defines.

    Read from the source, not by importing: this file imports no harness (it is
    one of the files that must run alone), and a name the model binds inside an
    ``if`` at module level is a name it has.
    """
    found = {}
    for path in sorted(glob.glob(os.path.join(root, "tests", "mock_ida", "*.py"))):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        names = set()
        blocks = [tree.body]
        while blocks:
            for node in blocks.pop():
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                    names.add(node.name)
                elif isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            names.add(target.id)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    names.add(node.target.id)
                elif isinstance(node, (ast.If, ast.Try)):
                    blocks.append(node.body)
                    blocks.append(getattr(node, "orelse", []))
                    blocks.extend(handler.body for handler in
                                  getattr(node, "handlers", []))
        found[os.path.basename(path)[:-3]] = names
    return found


def _ida_aliases(tree):
    """``{local name: model module}`` of the IDA modules a file imports.

    ``import ida_bytes`` and ``import ida_bytes as b`` only.  ``from ida_bytes
    import get_32bit`` binds a *function*, not a module: until round 213 this
    branch put the function's name in this map, so ``get_32bit(...)`` -- a bare
    name -- was read as an attribute of a module called ``get_32bit`` and never
    checked at all.  `_ida_functions` reads that form now.
    """
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(("ida_", "idc", "idautils")):
                    aliases[alias.asname or alias.name] = alias.asname or alias.name
    return aliases


def _ida_functions(tree):
    """``{local name: (model module, name)}`` of the IDA names a file imports.

    The other half of the same question, and the half a ``from`` import hides:
    ``from ida_bytes import get_32bit as read32`` puts a name the model must have
    in the file's namespace, and a call of ``read32`` has to fit it.  No file of
    this repository uses the form today -- which is why it was safe to be wrong
    about it -- and the walk reads it anyway.
    """
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith(("ida_", "idc", "idautils")):
                for alias in node.names:
                    found[alias.asname or alias.name] = (node.module, alias.name)
    return found


def _written_to_be_refused(tree):
    """The calls inside an ``assertRaises``: written *not* to fit, on purpose.

    `tests/test_apidocs.py` calls ``set_dock_pos(..., size=1)`` inside
    ``assertRaises(TypeError, ...)`` because the model must refuse a keyword the
    9.5 signature does not have.  A walk that fitted it would report the one call
    in the repository that is wrong by design, and the only way to silence it
    would be to stop checking the thing it is there to check.
    """
    refused = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("assertRaises", "assertRaisesRegex")):
            for argument in node.args:
                for inner in ast.walk(argument):
                    if isinstance(inner, ast.Call):
                        refused.add(id(inner))
    return refused


#: what one run of the name walk found: ``calls`` were fitted against a model
#: signature, ``refused`` were written inside an ``assertRaises``, ``unfitted``
#: named something with no ``def`` to fit (a constant, a class, a field)
IdaWalk = collections.namedtuple(
    "IdaWalk", "problems names calls unfitted probes refused")


def ida_problems(sources, model):
    """An `IdaWalk` of the IDA names the sources ask for and the calls they make.

    A name the model does not have is an ``AttributeError`` in IDA -- and a
    ``getattr(module, "name", default)`` probe whose name is misspelt is worse:
    the fallback is taken on every version, for ever, and nothing says so.
    """
    problems = []
    names = set()
    calls = unfitted = probes = refused = 0
    for module in sorted(sources):
        tree = ast.parse(sources[module])
        #: only the modules the model has: `tools/ida_probe.py` is imported as
        #: `ida_probe`, which starts with ``ida_`` and is not one of them
        aliases = {name: target for name, target in _ida_aliases(tree).items()
                   if target in model}
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and isinstance(node.ctx, ast.Load)):
                alias = node.value.id
                if alias in aliases:
                    names.add((aliases[alias], node.attr))
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "getattr" and len(node.args) > 1
                    and isinstance(node.args[0], ast.Name)
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[1].value, str)):
                alias = node.args[0].id
                if alias in aliases:
                    probes += 1
                    names.add((aliases[alias], node.args[1].value))
        imported = {name: target for name, target in _ida_functions(tree).items()
                    if target[0] in model}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in imported:
                    names.add(imported[node.id])
        refused_here = _written_to_be_refused(tree)
        for call in [node for node in ast.walk(tree) if isinstance(node, ast.Call)]:
            if id(call) in refused_here:
                refused += 1
                continue
            func = call.func
            if (isinstance(func, ast.Name) and func.id in imported):
                other, attr = imported[func.id]
            elif (isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id in aliases):
                other, attr = aliases[func.value.id], func.attr
            else:
                continue
            #: the sources are keyed by *file*: `ida_bytes.py`, while the alias
            #: names the module `ida_bytes`.  Without the suffix this looked up
            #: nothing and skipped every call -- and a skipped call is counted,
            #: so round 212's "607 calls, 0 wrong" was a count of calls it had
            #: not fitted to anything.  A test feeds it a model source to hold
            #: this line down.
            source = sources.get(other + ".py")
            definitions = _definitions(ast.parse(source)) if source else {}
            if other not in model or attr not in model[other]:
                #: the sweep at the end names it once, with the name; reporting
                #: it here as well would be the same fact twice, and a reader
                #: counting the output would count two defects where there is one
                unfitted += 1
                continue
            if any(isinstance(argument, ast.Starred) for argument in call.args):
                continue
            calls += 1
            node = (definitions.get(attr) or [None])[0]
            if node is None:
                unfitted += 1     # a constant or a class: no signature to fit
                continue
            reason = _fits(call, node, False)
            if reason:
                problems.append((module, call.lineno,
                                 "{}.{}: {}".format(other, attr, reason)))
    for module_name, name in sorted(names):
        if module_name in model and name not in model[module_name]:
            problems.append((module_name, 0, "the model has no " + name))
    return IdaWalk(problems, names, calls, unfitted, probes, refused)


class TestTheCallsOfThisPackage(unittest.TestCase):
    """A call whose arguments do not fit is a ``TypeError`` waiting for a user."""

    @classmethod
    def setUpClass(cls):
        cls.sources = _sources(ROOT)
        cls.problems, cls.seen = argument_problems(cls.sources)

    def test_every_call_fits_its_function(self):
        self.assertEqual([], self.problems,
                         "a call that cannot run: " + repr(self.problems[:4]))

    def test_the_walk_reads_every_file_of_the_repository(self):
        """The files on disk, so a new folder cannot escape the walk.

        The list of folders is not the list any more: the directory is read, and
        this test asks the directory.  Round 213 added ``tools/`` and the model
        under ``tests/mock_ida/`` -- the two folders no walk of this file read --
        and a fifth folder is read the day it appears.
        """
        on_disk = {os.path.basename(path)
                   for path in glob.glob(os.path.join(ROOT, "**", "*.py"),
                                         recursive=True)
                   if "__pycache__" not in path}
        on_disk.discard(OWN_FILE)          # the walk does not count itself
        self.assertEqual(on_disk, set(self.sources))
        for folder in ("tools", "tests/mock_ida", "pyclassinformer"):
            self.assertTrue(any(folder in path for path in glob.glob(
                os.path.join(ROOT, folder, "*.py"))), folder)
            self.assertTrue({os.path.basename(path) for path in
                             glob.glob(os.path.join(ROOT, folder, "*.py"))}
                            & set(self.sources), folder + " is not read")
        #: the number of calls the walk resolved, which is what makes the first
        #: test mean something: a walk that resolved nothing would pass too
        self.assertGreaterEqual(self.seen, 3000,
                                "the walk resolved only {} calls".format(self.seen))

    def test_the_counts_the_documentation_states(self):
        """``docs/inventory.md`` §8 and item 166 quote the two numbers."""
        flat = _flat_document()
        counted = "**{} calls, {} wrong**".format(self.seen, len(self.problems))
        self.assertTrue(counted in flat, "the inventory does not say: " + counted)

    def test_the_walk_refuses_each_way_a_call_can_be_wrong(self):
        """The checker is fed a source that is wrong in each way, and says so."""
        module = {
            "a.py": "def one(a, b=2):\n    return a\n"
                    "one(1, 2, 3)\n"                 # too many
                    "one()\n"                        # nothing for a
                    "one(1, c=2)\n"                  # no argument named c
                    "one(1, a=2)\n",                 # given twice
            "b.py": "from .a import one\none(1, 2, 3)\n",
        }
        problems, _seen = argument_problems(module)
        self.assertEqual(["3 arguments for 2", "3 arguments for 2", "given twice: a",
                          "no argument named c", "nothing for a"],
                         sorted(problem[2] for problem in problems), problems)

    def test_the_calls_it_cannot_follow_are_named(self):
        """A starred call, an object of unknown type, and ``**kwargs`` are skipped.

        They are skipped on purpose -- the walk does not know what
        ``u.get_refs_to()`` is -- and this test says so, so that a reader of the
        first test knows what it did *not* read.
        """
        module = {"c.py": "def one(a):\n    return a\n"
                          "one(*[1])\n"
                          "one(**{'a': 1})\n"
                          "u.one(1, 2, 3)\n"}
        problems, seen = argument_problems(module)
        self.assertEqual([], problems)
        self.assertEqual(0, seen)


class TestTheNamesThePackageAsksIDA(unittest.TestCase):
    """A name IDA does not have is an ``AttributeError``; a probe is worse."""

    @classmethod
    def setUpClass(cls):
        cls.sources = _sources(ROOT)
        cls.model = _model_names(ROOT)
        walk = ida_problems(cls.sources, cls.model)
        cls.problems, cls.names = walk.problems, walk.names
        cls.calls, cls.unfitted = walk.calls, walk.unfitted
        cls.probes, cls.refused = walk.probes, walk.refused

    def test_every_name_the_package_asks_ida_for_is_in_the_model(self):
        reported = [problem for problem in self.problems
                    if (problem[0], problem[2].replace("the model has no ", ""))
                    not in ELSEWHERE]
        self.assertEqual([], reported,
                         "a name the model does not have: " + repr(reported[:4]))

    def test_the_one_name_the_model_keeps_elsewhere(self):
        """The exception is one name, and the model really has it somewhere."""
        self.assertEqual({("ida_idaapi", "IDA_SDK_VERSION")}, set(ELSEWHERE))
        self.assertIn("IDA_SDK_VERSION", self.model["ida_pro"],
                      "the model no longer has the name it is kept in ida_pro for")
        self.assertNotIn("IDA_SDK_VERSION", self.model["ida_idaapi"])

    def test_the_counts_the_documentation_states(self):
        flat = _flat_document()
        missing = [problem for problem in self.problems
                   if (problem[0], problem[2].replace("the model has no ", ""))
                   not in ELSEWHERE]
        stated = "**{} names over {} modules, {} calls, {} probes, {} missing**".format(
            len(self.names), len({module for module, _name in self.names}),
            self.calls, self.probes, len(missing))
        self.assertTrue(stated in flat, "the inventory does not say: " + stated)

    def test_most_of_the_calls_are_fitted_not_merely_counted(self):
        """Round 212 counted 607 IDA calls and fitted none of them.

        The `sources` it was handed held no `ida_*.py`, and the lookup asked for
        the module name where the sources are keyed by file, so every call fell
        out at "no signature to fit" -- and a call that is counted and skipped
        looks exactly like a call that was checked.  557 of the 625 have a model
        signature now, and the floor is here so a regression to counting is red.
        """
        self.assertGreaterEqual(self.calls, 500,
                                "the walk fitted only {} calls".format(self.calls))
        self.assertLess(self.unfitted, self.calls,
                        "more calls carry no signature than carry one")
        for count in (self.calls, self.unfitted, self.probes, self.refused):
            self.assertGreater(count, 0)

    def test_a_call_written_to_be_refused_is_not_reported(self):
        """``assertRaises`` around a wrong call is the test of the wrongness."""
        model = {"ida_kernwin": {"set_dock_pos", "DP_TAB"}}
        sources = {"x.py": "import ida_kernwin\n"
                           "ida_kernwin.set_dock_pos(1, 2, 3)\n"
                           "self.assertRaises(TypeError, lambda: "
                           "ida_kernwin.set_dock_pos(1, 2, 3, size=1))\n",
                   "ida_kernwin.py": "def set_dock_pos(src, dest, orient, "
                                     "left=0, top=0, right=0, bottom=0):\n"
                                     "    return True\n"}
        walk = ida_problems(sources, model)
        self.assertEqual([], walk.problems, walk.problems)
        self.assertEqual(1, walk.calls)
        self.assertEqual(1, walk.refused)

    def test_the_walk_refuses_a_name_the_model_does_not_have(self):
        """The checker is fed an alias the model has and a name it has not."""
        model = {"ida_bytes": {"get_32bit", "BADADDR"}}
        sources = {"x.py": "import ida_bytes\n"
                           "ida_bytes.get_32bit(1)\n"
                           "ida_bytes.no_such_name(1)\n"
                           "getattr(ida_bytes, \"get_64bit\", None)\n"}
        walk = ida_problems(sources, model)
        self.assertEqual({("ida_bytes", "no_such_name"), ("ida_bytes", "get_64bit")},
                         {("ida_bytes", problem[2].replace("the model has no ", ""))
                          for problem in walk.problems})
        self.assertEqual(1, walk.calls)
        self.assertEqual(1, walk.probes)
        #: a name that exists is not reported, whatever it is given
        self.assertEqual([], ida_problems(
            {"x.py": "import ida_bytes\nida_bytes.BADADDR\n"}, model)[0])

    def test_a_name_imported_from_an_ida_module_is_read_too(self):
        """``from ida_bytes import get_32bit as read32`` is a name as well.

        Until round 213 the ``from`` form fell into the module map, so a call of
        the imported name was never looked at -- there is no such import in this
        repository, which is why nothing caught it.
        """
        model = {"ida_bytes": {"get_32bit", "get_16bit"}}
        #: the model's own source is in `sources`, which is what lets the walk fit
        #: the call: round 212 counted 607 calls and fitted none, because the
        #: `sources` it was handed held no `ida_*.py` and `_definitions()` found
        #: nothing to fit them against
        sources = {"x.py": "from ida_bytes import get_32bit as read32\n"
                           "from ida_bytes import get_16bit\n"
                           "read32(1, 2, 3)\n"          # three for two
                           "get_16bit(1)\n"
                           "get_16bit\n",               # read, not called
                   "ida_bytes.py": "def get_32bit(ea, flags=0):\n    return ea\n"
                                   "def get_16bit(ea):\n    return ea\n"}
        walk = ida_problems(sources, model)
        self.assertEqual({("ida_bytes", "get_32bit"), ("ida_bytes", "get_16bit")},
                         walk.names)
        self.assertEqual(2, walk.calls)
        self.assertEqual(1, len(walk.problems))
        self.assertIn("3 arguments for 2", walk.problems[0][2])
        missing = {"x.py": "from ida_bytes import no_such_name\n"
                           "no_such_name(1)\n"}
        self.assertEqual(1, len(ida_problems(missing, model)[0]))


class TestThePlaceholders(unittest.TestCase):
    """A template its call cannot fill is an ``IndexError`` inside an error path."""

    @classmethod
    def setUpClass(cls):
        cls.sources = _sources(ROOT)
        cls.problems = placeholder_problems(cls.sources)

    def test_every_template_is_filled(self):
        self.assertEqual([], self.problems,
                         "a template nothing fills: " + repr(self.problems[:4]))

    def test_the_templates_it_cannot_count_are_the_ones_named(self):
        """The blind spot is named, counted, and each one is a template.

        A `%` whose right-hand side is a name is a tuple the walk does not
        follow to its assignment -- `report % values` -- and a `.format()`
        given a starred tuple is a count nobody can take from the call.  The
        number is held here so that a new blind spot is a red test rather than
        a silence, and every line it names really is a template -- round 249
        added the 88th by writing the SWIG directive `%template(...)` inside a
        docstring, which the walk reads as a template like any other, round 254
        the 89th and 90th with the two messages that compare README's numbers
        with the walk's, round 261 the 91st with the gate that asks a spawn to
        name its bound, and round 268 took three back -- the two messages of
        `test_workflows.py` and the one the gate test it rewrote carried -- by
        writing them as `.format()`, which this walk counts.
        """
        skipped = uncounted(self.sources)
        self.assertEqual(UNCANNOT_COUNT, len(skipped), skipped[:6])
        self.assertEqual({"a name on the right", "a starred tuple"},
                         {why for _module, _line, why in skipped})
        for module, line, _why in skipped:
            #: a template can wrap over several lines, so the line the walk names
            #: is read with the three below it
            text = "\n".join(self.sources[module].splitlines()[line - 1:line + 3])
            self.assertTrue("format(" in text or "%" in text,
                            "{}:{} is not a template: {}".format(module, line, text))

    def test_the_counts_the_documentation_states(self):
        """``docs/inventory.md`` §8 and item 166 quote the three numbers."""
        flat = _flat_document()
        skipped = uncounted(self.sources)
        stated = "**{} templates, {} countable and all filled, {} the walk " \
                 "cannot count**".format(templates(self.sources),
                                         templates(self.sources) - len(skipped),
                                         len(skipped))
        self.assertTrue(stated in flat, "the inventory does not say: " + stated)

    def test_the_walk_refuses_each_way_a_template_can_be_short(self):
        module = {"d.py": "\"{} {}\".format(1)\n"         # one value for two
                          "\"{2}\".format(1)\n"            # an index nobody fills
                          "\"{name}\".format()\n"          # a name no keyword gives
                          "\"%s %s\" % (1,)\n"             # one value for two
                          "\"{}\".format(1, 2)\n"          # extra format arguments are dropped
                          "\"%s\" % (1, 2)\n"}             # an extra % value raises
        problems = placeholder_problems(module)
        self.assertEqual(5, len(problems), problems)
        self.assertEqual([1, 2, 3, 4, 6], [line for _module, line, _what in problems])


if __name__ == "__main__":
    unittest.main()
