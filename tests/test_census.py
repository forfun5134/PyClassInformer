"""The census: every integer literal, and what accounts for it (round 228).

``tools/census.py`` gives each integer literal of the package a role read off
its syntax.  A role that decides something must be cited by §5 or §9.4 of the
inventory; the structural roles say in words what the number is.  These tests
hold the roles the walk can produce, the tool against this repository, and the
rule's own teeth.
"""

import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import census  # noqa: E402  (the tool under test)


def cite(name, line):
    """A citation built at run time: a literal one would be read by the
    ``tools/sdk_check.py`` walk as a citation of a file that does not exist."""
    return "%s.py:%d" % (name, line)


def roles(source):
    """{value: role} for one module's text."""
    path = os.path.join(tempfile.mkdtemp(prefix="census_roles_"), "sample.py")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(source)
    try:
        return collection(path)
    finally:
        shutil.rmtree(os.path.dirname(path), ignore_errors=True)


def collection(path):
    import ast
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    census._parents(tree)
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            if node.value in census.TRIVIAL:
                continue
            out.setdefault("%d@%d" % (node.value, node.lineno), census._role(node))
    return out


class TestTheRoles(unittest.TestCase):
    """Every role the walk can give, from one line of real syntax."""

    def test_a_slice_bound_is_an_index(self):
        found = roles("def f(name):\n    return name[:-2]\n")
        self.assertEqual({"2@2": "subscript"}, found)

    def test_a_subscript_is_an_index(self):
        self.assertEqual({"2@2": "subscript"}, roles("def f(rows):\n    return rows[2]\n"))

    def test_a_shift_is_a_boundary(self):
        self.assertEqual({"8@2": "shift"}, roles("def f(off):\n    return off >> 8\n"))

    def test_a_mask_is_a_mask(self):
        self.assertEqual({"255@2": "mask"}, roles("def f(colour):\n    return colour & 255\n"))

    def test_a_column_width_is_a_width(self):
        found = roles('COLUMNS = [("Name", 50)]\n')
        self.assertEqual({"50@1": "mapping"}, found)

    def test_or_ed_with_an_ida_flag_is_still_a_width(self):
        found = roles('def f(chcol):\n    return [("Name", 50 | chcol("PLAIN"))]\n')
        self.assertEqual({"50@2": "width"}, found)

    def test_a_width_key_is_a_width(self):
        found = roles('COLUMNS = [{"key": "name", "width": 24}]\n')
        self.assertEqual({"24@1": "width"}, found)

    def test_a_named_constant_is_a_flag(self):
        self.assertEqual({"240@1": "flag"}, roles("MAX_FOLDER_NAME = 240\n"))

    def test_a_lowercase_assignment_decides(self):
        self.assertEqual({"4@1": "assign"}, roles("off = 4\n"))

    def test_a_default_argument_decides(self):
        found = roles("def f(max_try=100):\n    return max_try\n")
        self.assertEqual({"100@1": "default"}, found)

    def test_a_comparison_decides(self):
        found = roles("def f(n):\n    return n > 3\n")
        self.assertEqual({"3@2": "compare"}, found)

    def test_a_call_decides(self):
        found = roles("def f(g):\n    return g(4)\n")
        self.assertEqual({"4@2": "call"}, found)

    def test_an_indent_is_a_format(self):
        found = roles("import json\ndef f(doc, h):\n    return json.dump(doc, h, indent=2)\n")
        self.assertEqual({"2@3": "format"}, found)

    def test_a_getattr_fallback_is_a_fallback(self):
        found = roles('def f(mod):\n    return getattr(mod, "SFL_HEADER", 0x40)\n')
        self.assertEqual({"64@2": "fallback"}, found)

    def test_a_radix_is_a_radix(self):
        found = roles("def f(text):\n    return int(text, 16)\n")
        self.assertEqual({"16@2": "radix"}, found)

    def test_a_version_tuple_is_an_enumeration(self):
        found = roles("def f(v):\n    return v >= (9, 0)\n")
        self.assertEqual({"9@2": "enumeration"}, found)

    def test_a_zero_and_a_one_are_left_out(self):
        self.assertEqual({}, roles("def f(rows):\n    return rows[0] + 1\n"))

    def test_every_role_has_a_place_in_the_two_tables(self):
        for role in census.STRUCTURAL:
            self.assertIn(role, census.STRUCTURAL)
            self.assertTrue(census.STRUCTURAL[role])
        for role in census.DECIDING:
            self.assertNotIn(role, census.STRUCTURAL)


class TestThisRepository(unittest.TestCase):
    """The walk over the package, and the two tables of the inventory."""

    def test_there_is_no_literal_without_a_verdict(self):
        problems, _found = census.problems(ROOT)
        self.assertEqual([], problems)

    def test_the_walk_finds_the_package(self):
        found = census.literals(ROOT)
        self.assertGreater(len(found), 100)
        self.assertEqual(132, len(found))
        self.assertEqual(33, len(set(v for _f, _l, v, _r, _s in found)))

    def test_a_note_is_written_for_a_literal_that_is_here(self):
        """A note keyed by file, scope and value cannot go stale silently."""
        have = set((name, scope, value) for name, _l, value, _r, scope in census.literals(ROOT))
        self.assertTrue(census.NATURES)
        for key in census.NATURES:
            self.assertIn(key, have)

    def test_the_citations_cover_both_tables(self):
        sites = census.cited(ROOT)
        # §5's own rows and §9.4's must both be read: the pointer widths and the
        # two widget limits are cited at very different places
        self.assertIn(("qtutils.py", 85), sites)
        self.assertIn(("ida_compat.py", 1058), sites)


class TestTheRuleHasTeeth(unittest.TestCase):
    """A census that cannot complain proves nothing."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="census_tree_")
        os.makedirs(os.path.join(self.root, "pyclassinformer"))
        os.makedirs(os.path.join(self.root, "docs"))
        self.write("pyclassinformer/sample.py", "def f(n):\n    return n > 3\n")
        self.write("docs/inventory.md", "## 5. Hard-coded numbers\n\n| a |\n| --- |\n"
                                        "\n## 6. Doubtful\n\n### 9.4\n\n| a |\n| --- |\n\n### 9.5\n")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_an_uncited_comparison_is_a_complaint(self):
        problems, _found = census.problems(self.root)
        self.assertEqual(1, len(problems), problems)
        self.assertIn(cite("sample", 2), problems[0])

    def test_the_same_literal_cited_is_silent(self):
        self.write("docs/inventory.md",
                   "## 5. Hard-coded numbers\n\n| `3` | `%s` |\n"
                   "\n## 6. Doubtful\n\n### 9.4\n\n| a |\n| --- |\n\n### 9.5\n"
                   % cite("sample", 2))
        problems, _found = census.problems(self.root)
        self.assertEqual([], problems)

    def test_a_citation_past_the_end_of_the_file_is_a_complaint(self):
        self.write("docs/inventory.md",
                   "## 5. Hard-coded numbers\n\n| `3` | `%s`, `%s` |\n"
                   "\n## 6. Doubtful\n\n### 9.4\n\n| a |\n| --- |\n\n### 9.5\n"
                   % (cite("sample", 2), cite("sample", 99)))
        problems, _found = census.problems(self.root)
        self.assertEqual(1, len(problems), problems)
        self.assertIn("the file has", problems[0])

    def test_a_note_for_a_literal_that_is_gone_is_a_complaint(self):
        before = dict(census.NATURES)
        census.NATURES[("sample.py", "f", 99)] = "a note nobody can use"
        try:
            problems, _found = census.problems(self.root)
        finally:
            census.NATURES.clear()
            census.NATURES.update(before)
        self.assertTrue(any("a nature is written for" in p for p in problems), problems)


if __name__ == "__main__":
    unittest.main()
