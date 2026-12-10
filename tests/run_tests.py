#!/usr/bin/env python3
"""Run the offline PyClassInformer test suite.

    python3 tests/run_tests.py           # quiet
    python3 tests/run_tests.py -v        # verbose
    python3 tests/run_tests.py --shuffle # in another order, for the isolation

IDA is not required: ``tests/mock_ida`` provides a small model of the
IDAPython API (the one of IDA 9.5) and ``tests/fakepe.py`` builds synthetic
MSVC RTTI layouts for x86 and x64.

``--shuffle`` runs the same tests in a pseudo-random order (``--seed N`` picks
the order, ``0`` by default, and the seed is printed).  A test that only passes
where another test happens to have left the world as it wants it fails here;
the file order the suite is written in hides that (round 188).
"""

import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import harness  # noqa  (sets up sys.path)


def flatten(suite):
    """Every test of a suite, in the order the loader made them."""
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            for test in flatten(item):
                yield test
        else:
            yield item


def order(tests, seed):
    """The tests in the order ``seed`` gives them; the same seed, the same order."""
    tests = list(tests)
    random.Random(seed).shuffle(tests)
    return tests


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    verbosity = 2 if ("-v" in argv or "--verbose" in argv) else 1
    seed = 0
    if "--seed" in argv:
        #: the same answer the four tools give a wrong argument: a sentence and
        #: exit 2, not the ``IndexError``/``ValueError`` of the line below
        #: (round 188)
        after = argv[argv.index("--seed") + 1:]
        if not after or not after[0].isdigit():
            print("run_tests.py: error: --seed takes a number", file=sys.stderr)
            return 2
        seed = int(after[0])
    suite = unittest.TestLoader().discover(harness.HERE, pattern="test_*.py",
                                           top_level_dir=harness.HERE)
    if "--shuffle" in argv:
        tests = order(flatten(suite), seed)
        print("the {} tests run in the order seed {} gives: --seed {} to"
              " reproduce it".format(len(tests), seed, seed))
        suite = unittest.TestSuite(tests)
    result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
    print("")
    print("IDA version used by the mock: {}".format(
        ".".join(str(x) for x in __import__("pyclassinformer.ida_compat",
                                            fromlist=["IDA_VERSION"]).IDA_VERSION)))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
