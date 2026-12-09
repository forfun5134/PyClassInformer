import os
import json
import re

#: class names (or name prefixes) of well known libraries such as the STL and MFC
DEFAULT_RULES = os.path.join(os.path.dirname(__file__), "lib_classes.json")

#: the three ways a rule can name a class, in the order they are checked:
#: ``=`` an exact class name, ``startswith`` a name prefix, ``regex`` a regular
#: expression matched against the beginning of the name (``re.match``)
RULES = ("=", "startswith", "regex")


class lib_classes_checker_t(object):
    """Decides whether a class name belongs to a known library.

    The rules are read from a JSON file with three optional lists (see
    :data:`RULES`)::

        {"=": ["CWinApp"], "startswith": ["ATL::"], "regex": ["^std::.+_Myt$"]}

    An unreadable or malformed file is reported on the Output window and gives a
    checker that never matches, a missing key simply has no rule, and a value of
    the wrong type is dropped, because a broken rules file must never break the
    parsing of a database. The regular expressions are compiled once, and a
    broken pattern is reported once and then ignored.
    """

    def __init__(self, rules=DEFAULT_RULES):
        self.lib_class_ptns = {key: [] for key in RULES}
        self._regexes = []
        try:
            # the file is one a person edits, and a Windows editor writes UTF-8
            # with a byte order mark, which ``json`` refuses as "Unexpected UTF-8
            # BOM" -- the message the analyst then sees says the rules could not
            # be loaded, and every class stops being library code (round 96)
            with open(rules, encoding="utf-8-sig") as f:
                data = json.load(f)
        except Exception as e:
            print("[PyClassInformer] Warning: could not load {} ({}). "
                  "Known library classes will not be detected.".format(rules, e))
            data = None

        if isinstance(data, dict):
            for key in self.lib_class_ptns:
                values = data.get(key)
                if isinstance(values, list):
                    self.lib_class_ptns[key] = [v for v in values if isinstance(v, str)]

        # a bad pattern must not break the detection of the other ones: the
        # regular expressions are compiled once, and a broken one is reported
        for pattern in self.lib_class_ptns["regex"]:
            try:
                self._regexes.append(re.compile(pattern))
            except re.error as e:
                print("[PyClassInformer] Warning: ignoring the class rule {!r} "
                      "({}).".format(pattern, e))

    def does_class_startwith(self, name, ptns):
        """True when one of the ``startswith`` rules is a prefix of ``name``."""
        for ptn in ptns:
            if name.startswith(ptn):
                return True
        return False

    def does_class_match_regex_ptns(self, name):
        """True when a ``regex`` rule matches the beginning of ``name``.

        The patterns were compiled by :meth:`__init__`, so this asks them and
        not the text of the rule: the ``ptns`` argument this used to take was
        the former per-call API's, and nothing read it (round 166).
        """
        for regex in self._regexes:
            if regex.match(name):
                return True
        return False

    def _is_class_lib(self, name):
        if name in self.lib_class_ptns["="]:
            return True
        if self.does_class_startwith(name, self.lib_class_ptns["startswith"]):
            return True
        if self.does_class_match_regex_ptns(name):
            return True
        return False

    def is_class_lib(self, name):
        if not name:
            return False
        if self._is_class_lib(name):
            return True
        # also check the class name without its template arguments, so that
        # e.g. "std::vector<int>" also matches a "std::vector" pattern
        base = name.split("<")[0].strip()
        if base and base != name and self._is_class_lib(base):
            return True
        return False


#: the rules file is parsed once per database, not once per vftable
_checker = None


def get_checker():
    """The checker of this session; the rules file is only read the first time."""
    global _checker
    if _checker is None:
        _checker = lib_classes_checker_t()
    return _checker


def set_libflag(data):
    """Set ``libflag`` on the COL of every vftable whose class is a known one."""
    checker = get_checker()
    for vftable_ea in data:
        col = data[vftable_ea]

        # get the class name that owns the vftable
        class_name = col.name

        # check the class is a part of standard library classes such as STL and MFC
        col.libflag = col.LIBNOTLIB
        if checker.is_class_lib(class_name):
            col.libflag = col.LIBLIB

# Usage:
#     checker = lib_classes_checker_t()
#     checker.is_class_lib("std::vector<int>")   # True
#     checker.is_class_lib("CWinApp")            # True
#     checker.is_class_lib("CSimpleTextApp")     # False

