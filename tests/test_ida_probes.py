"""The IDA probe script, run against the model (``tools/ida_probe.py``, round 175).

`tools/ida_probe.py` only ever runs inside a real IDA, so until this round nothing
had ever executed it: the gate compiled it and held that each §6 doubt has a
probe, and a syntax error was the most it could catch.  Round 175 ran the script
against `tests/mock_ida/`, and two of the six probes died on their first call --
`ida_kernwin.get_chooser_obj()` and `idautils.Functions()` were documented in the
SDK (`kernwin.hpp:7438`, `idautils.py:201`) and missing from the model.  A probe
that raises in the session it was written for is worse than a missing row: it
looks like an answer.

So the model grew both functions, and this file runs every probe: each one must
answer, must print the row it belongs to, and the six rows must be the six the
inventory's §6 names.
"""

import contextlib
import io
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(HERE, "mock_ida"))

import ida_probe                                           # noqa: E402


class TestTheProbeScript(unittest.TestCase):
    """The six questions, run where no IDA is: the model."""

    def output(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            ida_probe.main([])
        return stream.getvalue()

    def sections(self):
        text = self.output()
        return re.split(r"\n== row ", text)[1:]

    def test_every_probe_answers(self):
        self.assertNotIn("the probe itself failed", self.output())

    def test_every_probe_prints_the_row_it_answers(self):
        sections = self.sections()
        self.assertEqual(6, len(sections))
        for section in sections:
            row = section.split(" ", 1)[0]
            self.assertIn("[row %s]" % row, section)

    def test_the_rows_are_the_doubts_the_inventory_names(self):
        with open(os.path.join(ROOT, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        section = text.split("## 6. Doubtful")[1].split("\n## ")[0]
        named = set()
        for line in section.splitlines():
            if line.startswith("|") and "row" in line:
                named.update(re.findall(r"\brows?\s+(\d+\.\d+)", line))
        printed = {section.split(" ", 1)[0] for section in self.sections()}
        self.assertEqual(named, printed)


if __name__ == "__main__":
    unittest.main()
