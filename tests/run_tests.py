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

The run also fails when a test leaked a file handle: the suite runs under
``warnings.catch_warnings(record=True)`` and every ``ResourceWarning`` it
emitted is printed with the file it names (round 245 -- ``-W
error::ResourceWarning`` cannot do this, see ``watch_resource_warnings()``).
"""

import gc
import os
import random
import sys
import unittest
import warnings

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


def watch_resource_warnings(body):
    """Run ``body`` and return the ``ResourceWarning``s it emitted.

    This is the only way to make a leaked handle *fail* something, and round 245
    found out why the obvious way does not work.  A file nobody closed is
    collected in a ``__del__``, and a warning raised there is reported through
    ``sys.unraisablehook``: Python prints ``Exception ignored in: …`` and
    carries on, so ``-W error::ResourceWarning`` exits **0** with a traceback in
    the output and no failure anywhere.  The workflow's "no unclosed file" step
    has run that command since round 181 and could not have failed for any of
    the seventy-two handles that round fixed.

    What does work is the filter: a warning recorded here is a warning that was
    *emitted*, whether the destructor raised or not, and it is the runner's own
    exit code that the step reads.  ``gc.collect()`` at the end collects what a
    test left in a module global, which is the shape a leak usually has.
    """
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            body()
        finally:
            gc.collect()             # what only the collector reaches is a leak too
    return [warning for warning in caught
            if issubclass(warning.category, ResourceWarning)]


def run_suite(suite, verbosity=1):
    """The suite under the handle watch: ``(result, the ResourceWarnings)``."""
    runner = unittest.TextTestRunner(verbosity=verbosity)
    outcome = []
    leaked = watch_resource_warnings(lambda: outcome.append(runner.run(suite)))
    return outcome[0], leaked


def report_leaks(leaked):
    """Say what leaked; ``True`` when something did.

    The line names the count and every handle, because "unclosed file
    <_io.TextIOWrapper name='…'>" is the only thing that says *which* file, and
    the traceback a destructor prints points at the destructor rather than at
    the reader that forgot to close.
    """
    if not leaked:
        return False
    print("")
    print("{} {} nobody closed in this run: a leaked handle locks the file "
          "on Windows, where IDA runs."
          .format(len(leaked), "handle" if len(leaked) == 1 else "handles"))
    for warning in leaked:
        print("  " + str(warning.message))
    return True


def say_the_order(seed, result):
    """Name the seed of a shuffled run that failed, at the end of the output.

    The order is printed before the run, and a CI log is read from its tail: a
    thousand dots and a failure list later, the line that says *which* order
    drew the failure is a screen away.  Round 210's red run was one shuffled
    order -- `--shuffle --seed 0` at that commit fails in
    `test_port_file_checks`, and the same tests in the file order pass -- and
    the seed is the whole of what reproduces it (round 247).
    """
    if result.wasSuccessful():
        return False
    print("")
    # "this run was", not "the order caused it": a shuffled run can be red for
    # a reason that has nothing to do with the order, and the seed is still the
    # way back to this output
    print("this run was seed {}: python3 tests/run_tests.py --shuffle --seed {}"
          " draws the same order again".format(seed, seed))
    return True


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
    shuffled = "--shuffle" in argv
    suite = unittest.TestLoader().discover(harness.HERE, pattern="test_*.py",
                                           top_level_dir=harness.HERE)
    if shuffled:
        tests = order(flatten(suite), seed)
        print("the {} tests run in the order seed {} gives: --seed {} to"
              " reproduce it".format(len(tests), seed, seed))
        suite = unittest.TestSuite(tests)
    result, leaked = run_suite(suite, verbosity)
    print("")
    print("IDA version used by the mock: {}".format(
        ".".join(str(x) for x in __import__("pyclassinformer.ida_compat",
                                            fromlist=["IDA_VERSION"]).IDA_VERSION)))
    # the run fails here and not at `-W error::ResourceWarning`: see
    # watch_resource_warnings() (round 245)
    if report_leaks(leaked):
        return 1
    if shuffled:
        say_the_order(seed, result)      # the tail of a CI log is what is read
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
