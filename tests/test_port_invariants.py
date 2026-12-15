"""The port tool's preview is the run, and its counters are what happened.

Every test of ``test_port.py`` asks about one answer of the tool: a name, a
refusal, a sentence.  This module asks the *sums* -- the four sentences the
counters make -- and asks them over databases and port files that are generated
rather than written, because a fixture that somebody typed is a fixture of the
cases somebody thought of.

The four answers, for every seed:

* the preview (``dry_run=True``) writes no name into the database;
* the preview's counters are the run's counters, field for field -- the run
  applies the same document to a *second copy* of the same database, so the two
  answers are comparable (round 269 found this one broken: a name the file gave
  to two slots was counted as a rename by the preview and as a refusal by the
  run, because only the run had asked IDA);
* the slot counters add up to the slots of the vftables the plan matched, so no
  slot is counted twice or not at all;
* ``renamed`` is the number of functions whose name changed, and ``added`` the
  number of functions that were made.

The seeds are the fixture.  ``SEEDS`` is a range, the databases come from
``harness`` (single inheritance, multiple inheritance, a class outside the first
one, non-ASCII names, and -- in half the seeds -- one of the three damaged method
lists ``test_port`` builds), and the port file is the document of the source
database with a dozen kinds of damage done to it.
"""

import copy
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import harness
import test_port

#: the counters a slot bumps, one per slot: the sum is the number of slots of the
#: matched vftables.  ``library`` and ``hierarchy`` are per vftable, and the
#: comment counters are per comment
SLOT_KEYS = ("renamed", "same", "kept", "no_function", "no_name", "pure",
             "ctor", "not_a_name", "too_long", "failed", "raised", "added",
             "taken")

#: how many generated cases this module asks.  Each seed is two databases and a
#: document, and the whole loop takes under a second
SEEDS = range(20)

#: a class the first fixture does not have: the port file names a class this
#: database has not seen, which is one of the ways a document is unmatched
EXTRA = harness.SI_CLASSES + [
    {"name": "Zebra", "bases": [], "vftables": [
        {"offset": 0, "methods": ["Zebra::run", "Zebra::stop"]}]}]

#: names no ASCII database of this repository has, and a class that derives from
#: one (the mangled names of the two are built from them)
NON_ASCII = [
    {"name": "K\u00e4se", "bases": [], "vftables": [
        {"offset": 0, "methods": ["K\u00e4se::schneiden", "K\u00e4se::reifen"]}]},
    {"name": "K\u00e4seKind", "bases": ["K\u00e4se"], "vftables": [
        {"offset": 0, "methods": ["K\u00e4seKind::reifen"]}]}]

FIXTURES = (harness.SI_CLASSES, harness.MI_CLASSES, NON_ASCII, EXTRA)

#: the three damaged method lists ``test_port`` builds, and why each is a case:
#: a walk that stops early, two slots of one function, and two classes sharing
#: one (rounds 121, 132 and 133 are the answers they forced)
DAMAGE = ("stop", "share", "between")


def document_of(classes, how):
    """The port file of ``classes``, from a database damaged in ``how``, or not."""
    import pyclassinformer.pci_port as pci_port
    if not how:
        _img, _result, document = test_port.port_of(classes)
        return document
    img, _expected = harness.build(classes, x64=True)
    if how == "stop":
        test_port.stop_a_slot(img)
    elif how == "share":
        test_port.share_a_slot(img)
    else:
        test_port.share_between_classes(img)
    result = harness.quiet(harness.parse, img)
    return pci_port.collect(result)


def damaged(rng, document):
    """A dozen kinds of damage, and the reasons they are the ones worth asking.

    Each is something an analyst or an older build of this tool could put in the
    file: a name that is not an identifier, a name past ``MAXNAMELEN``, a name
    two slots share, an empty name, a signature of another build, a comment, a
    row of another class, a method list one short or one long, and a class name
    the other database does not have.
    """
    document = copy.deepcopy(document)
    for row in document["vftables"]:
        if rng.random() < 0.3:
            rng.shuffle(row["methods"])
        for method in row["methods"]:
            draw = rng.random()
            if draw < 0.15:
                method["name"] = "not an identifier"
            elif draw < 0.25:
                method["name"] = "Dog::" + "x" * 600
            elif draw < 0.35:
                method["name"] = ""
            elif draw < 0.45:
                method["signature"] = "void __cdecl other(void)"
            elif draw < 0.52:
                method["comment"] = "a comment of the other database"
            elif draw < 0.58:
                method["repeatable"] = "a repeatable note of the other database"
        if rng.random() < 0.2 and len(row["methods"]) > 1:
            row["methods"] = row["methods"][:-1]
            row["slots"] = len(row["methods"])
        if rng.random() < 0.2:
            row["methods"].append({"name": "", "method": "", "signature": "",
                                   "pure": False, "comment": "",
                                   "repeatable": ""})
            row["slots"] = len(row["methods"])
        if rng.random() < 0.2:
            row["class"] = row["class"] + "_in_another_build"
        if rng.random() < 0.15:
            row["comment"] = "the class comment of the other build"
    return document


def case(seed):
    """``(classes, document, options)`` for one seed -- the same every time."""
    rng = random.Random(seed)
    classes = FIXTURES[rng.randrange(len(FIXTURES))]
    how = rng.choice((None, None, None) + DAMAGE)
    document = damaged(rng, document_of(classes, how))
    return classes, document, rng.random() < 0.3


def names(result):
    """``{function start: name}`` for every slot of a parse."""
    import ida_funcs
    return {vfea: ida_funcs.get_func_name(vfea)
            for col in result.values() for vfea in col.vfeas}


class TestTheCountersAreWhatHappened(unittest.TestCase):
    """Four sums, over twenty generated databases and port files."""

    def run_one(self, seed):
        """``(preview, run, before, after, matched slots)`` for one seed."""
        import pyclassinformer.pci_port as pci_port
        classes, document, force = case(seed)
        options = pci_port.port_options(force=force)
        # the preview, on one copy of the database
        _img, preview_db = test_port.target_of(classes)
        before = names(preview_db)
        preview, _said = harness.capture_stdout(
            pci_port.apply_document, document, preview_db,
            options=options, dry_run=True)
        self.assertEqual(before, names(preview_db),
                         "seed {}: the preview wrote a name".format(seed))
        # the run, on a second copy of the same database
        _img, run_db = test_port.target_of(classes)
        after = names(run_db)
        run, _said = harness.capture_stdout(
            pci_port.apply_document, document, run_db, options=options)
        if run is None:
            # a document the tool refuses says so and writes nothing: the
            # preview has to have refused it too, which the sentence above does
            self.assertIsNone(preview, "seed {}: the run refused what the "
                                       "preview accepted".format(seed))
            return None, None, before, names(run_db), 0
        plan = pci_port.plan(document, run_db)
        slots = sum(len(entry["actions"]) for entry in plan["matched"])
        return preview, run, before, names(run_db), slots

    def test_the_preview_counts_what_the_run_counts(self):
        """The one answer a preview has to get right is the run's own."""
        asked = 0
        for seed in SEEDS:
            preview, run, _before, _after, _slots = self.run_one(seed)
            if run is None:
                continue
            asked += 1
            self.assertEqual(preview, run,
                             "seed {}: the preview and the run disagree"
                             .format(seed))
        self.assertGreater(asked, len(SEEDS) // 2,
                           "the fixture stopped producing documents to apply")

    def test_every_slot_is_counted_once(self):
        """The slot counters are the slots of the matched vftables, exactly."""
        for seed in SEEDS:
            _preview, run, _before, _after, slots = self.run_one(seed)
            if run is None:
                continue
            counted = sum(run.get(key, 0) for key in SLOT_KEYS)
            self.assertEqual(slots, counted,
                             "seed {}: {} slots, {} counted ({})".format(
                                 seed, slots, counted,
                                 {key: run[key] for key in SLOT_KEYS
                                  if run.get(key)}))

    def test_a_rename_is_a_name_that_changed(self):
        """``renamed`` is the database's answer, not a count of intentions."""
        for seed in SEEDS:
            _preview, run, before, after, _slots = self.run_one(seed)
            if run is None:
                continue
            changed = [ea for ea in before if before[ea] != after[ea]]
            self.assertEqual(run.get("renamed", 0), len(changed),
                             "seed {}: says {} renamed, {} names changed"
                             .format(seed, run.get("renamed", 0), len(changed)))

    def test_a_function_added_is_a_function_that_is_there(self):
        """``added`` is a function the run made, and the slot had none."""
        for seed in SEEDS:
            _preview, run, before, after, _slots = self.run_one(seed)
            if run is None:
                continue
            made = [ea for ea in after if ea not in before]
            self.assertEqual(run.get("added", 0), len(made),
                             "seed {}: says {} added, {} functions made"
                             .format(seed, run.get("added", 0), len(made)))

    def test_the_fixture_still_asks_the_questions_it_was_written_for(self):
        """A fixture that stopped reaching a case would be a green test of nothing.

        The cases are the counters ``test_port`` has a test for one at a time: a
        slot the file leaves empty, a name this database cannot keep (both ways
        -- a character and a length), a name another item holds, a slot that
        keeps its name, and a comment that travels.  If a change to the tool (or
        to ``damaged()``) stops a case from happening, this test says so before
        the four sums above can call themselves covered.

        ``same`` and ``kept`` are not in this list, and they are the two the
        generated databases cannot reach: one needs a function this database
        already named the way the file does, the other a name an analyst gave,
        and ``target_of()`` names every function ``sub_...``.  Each has its own
        test below, on a database that is prepared for it.
        """
        seen = set()
        for seed in SEEDS:
            _preview, run, _before, _after, _slots = self.run_one(seed)
            if run is None:
                continue
            seen.update(key for key in SLOT_KEYS if run.get(key))
            for key in ("comment", "hierarchy"):
                if run.get(key):
                    seen.add(key)
        wanted = {"renamed", "no_name", "too_long", "not_a_name", "taken",
                  "comment"}
        self.assertEqual(set(), wanted - seen,
                         "these cases stopped happening: {}"
                         .format(", ".join(sorted(wanted - seen))))

    def test_a_second_port_of_one_file_writes_nothing(self):
        """The port is idempotent: a name it wrote is a name it would not rewrite.

        The second application of one document to the database the first one
        named is the case ``same`` is for, and it is the one a user hits by
        running the entry twice.  ``renamed`` has to be zero -- a name that is
        already there is not a second rename -- and the slot counters still add
        up to the slots, which is what makes the four sums above hold for a
        database somebody has already ported into.
        """
        import pyclassinformer.pci_port as pci_port
        _img, _result, document = test_port.port_of(harness.SI_CLASSES)
        options = pci_port.port_options()
        _img, result = test_port.target_of(harness.SI_CLASSES)
        first, _said = harness.capture_stdout(
            pci_port.apply_document, document, result, options=options)
        self.assertEqual(4, first.get("renamed"), first)
        second, _said = harness.capture_stdout(
            pci_port.apply_document, document, result, options=options)
        self.assertIsNotNone(second)
        self.assertEqual(0, second.get("renamed", 0),
                         "a second port renamed {} functions"
                         .format(second.get("renamed")))
        self.assertEqual(4, second.get("same"), second)
        plan = pci_port.plan(document, result)
        slots = sum(len(entry["actions"]) for entry in plan["matched"])
        self.assertEqual(slots, sum(second.get(key, 0) for key in SLOT_KEYS))

    def test_a_name_the_analyst_gave_here_stays(self):
        """``kept`` is ``_ida_owns_name()``'s answer, on a name a person typed.

        The tool asks ``has_user_name()`` (bytes.hpp:943) and a name somebody
        wrote is knowledge of *this* database: the port keeps it and says so.
        The name is planted through ``set_name()``, which is what an analyst's
        name is, and the document names that slot something else -- without
        ``force``, which is the one option that overwrites it.
        """
        import ida_idaapi
        import ida_name
        import pyclassinformer.pci_port as pci_port
        _img, _result, document = test_port.port_of(harness.SI_CLASSES)
        _img, result = test_port.target_of(harness.SI_CLASSES)
        plan = pci_port.plan(document, result)
        actions = [action for entry in plan["matched"]
                   for action in entry["actions"] if action["name"]]
        self.assertEqual(4, len(actions))
        action = actions[0]
        self.assertTrue(ida_name.set_name(action["ea"], "analyst_named_this",
                                          ida_name.SN_NOWARN))
        counters, said = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=pci_port.port_options(force=False))
        self.assertIsNotNone(counters)
        self.assertEqual(1, counters.get("kept"),
                         "the name an analyst gave was not kept: {}"
                         .format({key: counters[key] for key in SLOT_KEYS
                                  if counters.get(key)}))
        self.assertEqual(3, counters.get("renamed"), counters)
        self.assertIn("kept their name", said)
        # and the name is still there, at its own address
        self.assertEqual(action["ea"],
                         ida_name.get_name_ea(ida_idaapi.BADADDR,
                                              "analyst_named_this"),
                         "the analyst's name moved or was overwritten")


if __name__ == "__main__":
    unittest.main()
