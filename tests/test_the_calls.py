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
  *class* is handed the instance by the caller.  Round 211 found **3111** such
  calls -- the package, the plugin and the suite -- and none of them wrong.
* **the placeholders** -- every ``"…".format(…)`` and every ``"…" % (…)`` is
  counted: an automatic ``{}`` or an index ``{2}`` the call does not fill, the
  names of a ``"{name}"`` template no keyword gives, and a ``%s`` the
  right-hand side has no value for.  Round 211 found **614** templates, **574**
  of them countable and all filled, and **40** the walk cannot count -- a
  ``.format(*tuple)``, or a ``%`` whose right-hand side is a name the walk does
  not follow -- each of which it says so about, in ``uncounted()``.

What is *not* checked, and cannot be from the syntax tree: a call on an object
whose type the walk does not track (``u.get_refs_to()``), a call with ``*args``
or ``**kwargs`` at the site, and a function wrapped by a decorator that changes
its signature (this package uses only ``staticmethod``, ``classmethod`` and
``property``).  The walk skips those and says so; the self-checks below feed it
a source that is wrong in each way and hold that it says so.
"""

import ast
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
#: point of holding it.
UNCANNOT_COUNT = 40


def _flat_document():
    """``docs/inventory.md`` with its whitespace flattened, so prose can be found."""
    with open(os.path.join(ROOT, "docs", "inventory.md"), encoding="utf-8") as handle:
        return " ".join(handle.read().split())


def _sources(root):
    """``{basename: text}`` for the package, the plugin, and the tests."""
    sources = {}
    for path in sorted(glob.glob(os.path.join(root, "pyclassinformer", "*.py"))):
        with open(path, encoding="utf-8") as handle:
            sources[os.path.basename(path)] = handle.read()
    for extra in [os.path.join(root, "pyclassinformer_plugin.py")] + sorted(
            glob.glob(os.path.join(root, "tests", "*.py"))):
        with open(extra, encoding="utf-8") as handle:
            sources[os.path.basename(extra)] = handle.read()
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
        """The files on disk, so a new module cannot escape the walk."""
        on_disk = {os.path.basename(path) for path in
                   glob.glob(os.path.join(ROOT, "pyclassinformer", "*.py"))}
        on_disk.add("pyclassinformer_plugin.py")
        on_disk |= {os.path.basename(path) for path in
                    glob.glob(os.path.join(HERE, "*.py"))}
        self.assertEqual(on_disk, set(self.sources))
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


class TestThePlaceholders(unittest.TestCase):
    """A template its call cannot fill is an ``IndexError`` inside an error path."""

    @classmethod
    def setUpClass(cls):
        cls.sources = _sources(ROOT)
        cls.problems = placeholder_problems(cls.sources)

    def test_every_template_is_filled(self):
        self.assertEqual([], self.problems,
                         "a template nothing fills: " + repr(self.problems[:4]))

    def test_the_templates_it_cannot_count_are_forty(self):
        """The blind spot is named, counted, and each one is a template.

        A `%` whose right-hand side is a name is a tuple the walk does not
        follow to its assignment -- `report % values` -- and a `.format()`
        given a starred tuple is a count nobody can take from the call.  The
        number is held here so that a new blind spot is a red test rather than
        a silence, and every line it names really is a template.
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
