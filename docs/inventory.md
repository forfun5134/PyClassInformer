# What is missing, doubtful, hard-coded or unimplemented

Round 163 asked for one place that answers, for every part of this plugin a
reader could call unfinished, *what it is and why it is that way* -- a `pass`
body, a number with no name, a function nobody calls, a place the docs call a
guess.  This file is that answer.  It was written by walking the source four
ways and reading every hit:

1. every comment that admits something -- `TODO`, `FIXME`, `HACK`, `XXX`,
   "guess", "probably", "may be", "workaround", "on IDA", "untested";
2. the syntax tree: functions and methods whose body is a docstring, a `pass`,
   or a constant; module-level names nothing reads; parameters nothing reads;
3. the call graph: every function, method and class reached from nothing in the
   package -- then, for each, whether a test or IDA itself is the caller;
4. every integer and string literal that decides behaviour, with its guard and
   the test that holds the guard.

Nothing here is a wish list: each row is either a decision with a reason or a
defect this round fixed.  The rows that need a real IDA are marked as such and
point at [`docs/real-ida-checks.md`](/docs/real-ida-checks.md), because no
offline suite can settle them.

## 1. What has no implementation -- and is right to have none

| Site | What IDA asks | Why nothing happens |
| --- | --- | --- |
| `mc_tree.my_dirspec_t.get_attrs()` (`mc_tree.py:162`) | "print additional attributes of the entry. for example, is union? is mapped?" (`dirtree.hpp:146`), as a `qstring` | A folder is a class name and a row is a method name; neither has an attribute the name does not already say.  The answer is `""` -- the *type* the method returns -- and it was an empty `pass` (`None`) until this round (§2) |
| `mc_tree.my_dirspec_t.unlink_inode()` (`mc_tree.py:175`) | "event: unlinked an inode" (`dirtree.hpp:156`) | The SDK's own body is empty -- the only method of the class that has a default -- and this dirspec owns no resource: `inodes` is the line index (an inode *is* its position), `name_index` maps a path to it, and a parse builds a new tree rather than removing entries from this one |
| `mc_tree.mc_tree_t.OnInsertLine()` (`mc_tree.py:488`), `OnDeleteLine()` (`:501`) | "User asked to insert an element" (`py_kernwin_choose.py:333`) and "User deleted an element" (`:342`), answered `(changed, selection)` (`plugins/idapython/examples/ui/tabular_views/custom/choose.py:105-119`) | The rows are the parsed methods and the next parse decides what is there; the chooser sets no `CH_CAN_INS`/`CH_CAN_DEL`, so IDA does not offer the keys.  The answer is the documented "as it was": `(Choose.NOTHING_CHANGED, sel)` |
| `mc_tree.mc_tree_t.OnEditLine()` (`mc_tree.py:509`) | F2 on a cell, because the chooser sets `CH_RENAME_IS_EDIT` ("triggering a 'edit/rename' (i.e., F2 shortcut) on a cell, should call the edit() callback for the corresponding row", `kernwin.hpp:3251`) | This one *is* reachable, and it changes nothing: a name of this tree comes from the binary.  The answer is the same documented pair, not `None` |
| `mc_tree.mc_tree_t.OnRefresh()` (`mc_tree.py:541`) | "The chooser needs to be refreshed." (`py_kernwin_choose.py:387`), not fired: nothing in the plugin asks | `None` is the SDK's own answer -- `return None # call standard refresh` (`choose.py:121-123` of the same example) -- and the rows are built once, in `__init__()` |
| `SymbolVftable`'s constant properties (`msvc_rtti.py:1699-1737`) | nothing: this is the "vftable of which only a symbol knows the class (no RTTI for it)" object, and the list, the reports and the comments have to render it next to a real locator | Every one of them answers "not there": `flags`/`flag_names` `""`, `nb_bases` `0`, `bases` `[]`, `paths` `{}`, `bcaea` `BADADDR`.  They exist so that one renderer handles both kinds of row -- `has_rtti = False` (`:1665`) is what tells the surfaces to skip the RTTI lines -- and the class docstring (`:1646-1658`) says so above them |

The three chooser callbacks and the two dirspec callbacks are the whole of
"implemented as `pass`" in the package; each one now either answers the
documented type or says in its docstring why the empty answer is the right one.

## 2. Where the code (or the model) answered the wrong thing

Four sites returned a value no SDK line documents, and one model constant said
something the SDK does not.  All five are fixed; the tests name the SDK line.

| Site | What was wrong | SDK | Fixed by |
| --- | --- | --- | --- |
| `tests/mock_ida/ida_kernwin.py` `Choose.NOTHING_CHANGED`/`ALL_CHANGED` | They were `(0,)` and `(1,)` -- the *tuples the examples return* -- so the plugin's own `(Choose.NOTHING_CHANGED, )` (`mc_tree.py:477`, `pci_chooser.py:371`) was a tuple inside a tuple and no test could tell it from the right answer.  `SELECTION_CHANGED` was missing | `NOTHING_CHANGED 0`, `ALL_CHANGED 1`, `SELECTION_CHANGED 2` (`py_kernwin_choose.py:101-104`) | the three scalars, and `test_ui.py` asserts them |
| `mc_tree.my_dirspec_t.get_attrs()` | `None`, not a string | `qstring get_attrs(inode_t)` (`dirtree.hpp:146`) | `return ""` |
| `mc_tree.mc_tree_t.OnInsertLine/OnDeleteLine/OnEditLine` | `None`, not the documented pair; `OnEditLine` can be reached through `CH_RENAME_IS_EDIT` | `(Choose.ALL_CHANGED, n)` / `(Choose.NOTHING_CHANGED, )` (`choose.py:105-128`) | `(Choose.NOTHING_CHANGED, sel)` |
| `mc_tree.mc_tree_t.OnSelectionChange()` | unpacked `dirspec.get_name_idx()`, which answers `None` for an inode that is not an entry: a `TypeError` inside a UI callback | `get_name()` "return false if the entry does not exist" (`dirtree.hpp:133-137`) -- the Python side answers `None` | the guard, and a test that a selection with no entry changes nothing |

The mock divergence is the one that mattered beyond the test: `constants` in
`tools/sdk_check.py` compared integers and skipped every other uppercase name of
the model in silence, so a tuple where the SDK has a scalar was compared with
nothing.  Round 164 closed it -- the check partitions the model's uppercase
names (269 integers, 39 that are not numbers) and reports a name the SDK gives a
number to that the model gives something else to, with the line that has it
(§4.100 of the API doc).  Pointed at the model of this round it prints
`NOTHING_CHANGED  ida_kernwin.py:526 model is a tuple, header 0x0` and exits 1.

## 3. Dead code, removed

| Name | Why it was dead | How it was found |
| --- | --- | --- |
| `pci_utils.utils.get_refs_to_by_type_name()` | zero references in the package, the plugin and the tests; the type-system question it asked is `ida_compat.get_struct_tid()`'s | call-graph walk |
| `msvc_rtti.RTTIBaseClassDescriptor.short_flags` | zero references; `flags_to_short()` is still the CHD's own line (`msvc_rtti.py:1126`) and a test's | call-graph walk |
| `ida_compat.IS_IDA_95_OR_LATER` | read by nothing but the test that asserted its value; the flag it describes is asked of the module itself (`XREF_EXACT = getattr(...)`, `ida_compat.py:198`) | call-graph walk |
| `pci_utils.ida_9_or_later` (round 162) | the same shape: a snapshot of a version that the code asks the module for | call-graph walk |

Removing the three of this round took 13 lines with them and shifted every
citation below them; the `file.py:NNN` citations in the docs were moved by the
same count, and §7's coverage figures were re-measured rather than adjusted.

## 4. Defined, and reached by a test only

These are *not* dead: each has a caller, and the caller is a test or IDA.  The
list is here so that a reader who greps for a name and finds only `tests/` knows
that this is the decision and not an oversight.

| Name | Its caller | Why it stays |
| --- | --- | --- |
| `pyclassinformer.PLUGIN_ENTRY` | IDA, by name, when it loads the file | it is the entry point |
| `pyclassinformer_plugin.updated_actions()` | IDA's `ui_hooks_t`, after the actions exist | it is a hook, not a call |
| `msvc_rtti.find_symbol_vftables()`, `pci_utils.utils.as_tuple()`, `pci_port.build_document()`, `pyclassinformer.parse_rtti()`, `pci_chooser.PCIChooser.get_hierarychy()`/`get_hierarychy_order()`, `pci_utils.utils.get_strlen()`, `ida_compat.get_struct_tid()`, `ida_compat.has_module()` | the tests, through the documented seam | each is the seam the test needs -- `parse_rtti()` is documented as "the entry point for scripts that only need the parsing result", `build_document()` as "the port file of `result` as JSON text", the two `get_hierarychy*()` carry their historical spelling so that a caller written against an older release still works (the test that covers them is named `test_backwards_compatible_helpers`) |

The rule the gate enforces (§8) is about *constants*, where no caller can exist
by definition.  A function reached only by a test is listed, not deleted: the
alternative removes the only test of the code path it exercises.

## 5. Hard-coded numbers

Each is a bound on something a corrupt or enormous database could otherwise make
the plugin do.  The column says what happens *at* the bound.

| Literal | Site | Bounds | At the bound | Test |
| --- | --- | --- | --- | --- |
| `240` | `mc_tree.MAX_FOLDER_NAME` (`:84`) | the name of a tree folder | the name is cut to 240 characters and a `+<8 hex>` digest of the whole name is appended, so two long names cannot share a folder; `sanitize_name()` says so (`:88-109`) | `test_ui.py` `test_a_long_name_is_shortened_but_stays_unique`, `test_a_long_name_with_a_separator_does_not_meet_its_twin` |
| `8192` | `pci_utils.get_vtbl_methods(max_entries=8192)` (`:272`) | the slots read from one vftable | the walk stops and reports `{"slot","value","reason":"limit","max_entries"}`, and the report line says "cut at 8192 slots" (`msvc_rtti.py:621`) | `test_utils.py` (the `max_entries=1`/`=2` cases), `test_report.py` |
| `8192` | `pci_utils.utils.get_strlit(max_len=8192)` (`:489`) | the bytes of one mangled class name | the string is not returned and the warning says how long it was and what it dropped | `test_utils.py` `test_a_string_longer_than_the_limit_is_reported` |
| `8192` | `pci_utils.utils.get_strlen(max_len=8192)` (`:529`) | the same, for the length | `None`, as above | the same test |
| `0x4000` | `msvc_rtti.MAX_BASE_CLASSES` (`:69`) | the `numBaseClasses` of a hierarchy | the hierarchy is refused with the count in the warning ("16385 entries") and the class is reported without bases | `test_rtti.py` `TestTheHierarchyCount` (this round -- the bound had no test and no mention in the docs) |
| `100` | `qtutils.get_widget(max_try=100)` (`:90`), `get_qmain_window()` (`:111`) | how many parents are walked up a widget | the walk ends and the caller gets `None`, which "the widget is not there" already means | `test_qtutils.py` drives the walk with `max_try=1/2/3` |
| `"1.1"` | `pci_report.PLUGIN_VERSION` (`:71`) | not a bound: the version written into every report and port file and returned by the plugin's `get_version()` | -- | `test_report.py` |

The literals that stay literals are the ones that are *facts* of the format, not
bounds: `".text"`, `".data"`, `".rdata"` (the PE segment names, `pci_utils.py`
`segment_view`), `"??_7"` (the vftable symbol, `msvc_rtti.VFTABLE_SYMBOL`),
`"??_R0"`/`"??_R1"`/`"??_R2"`/`"??_R3"`/`"??_R4"` (the RTTI symbols), the
`"??0"`/`"??1"`/`"??_G"`/`"??_E"`/`"??_D"` prefixes the port reads a
constructor/destructor from (`pci_port.py:355`), and `"Functions"` -- IDA's own
window title, which `get_func_colors.get_chooser_data()` defaults to and the dock
call in `pyclassinformer.py:165` names.

## 6. Doubtful, and what would settle it

These are the places where the plugin does something defensible that no test can
prove, because the other side of the call is IDA:

| Doubt | What the code does | What settles it |
| --- | --- | --- |
| `ida_typeinf.apply_tinfo(TINFO_DEFINITE)` refusing a type | the plugin passes the flag and reports a `False` as "not applied" | real IDA, row 9.39 |
| `get_chooser_rows(GCRF_ALL)` on 9.3 (the comment at `get_func_colors.py:52-57` says "may crash") | the call is guarded and its answer is used only when the kernel gives rows | real IDA, row 9.37, on 9.3 and on 9.5 |
| the dock-position workaround (`pyclassinformer.py:148-153`) | a second `set_dock_pos()` after the first, because the first sometimes lands wrong | real IDA, the dock rows of `real-ida-checks.md` |
| `"IDA 9.5 ships Qt 6.12"` | the claim was removed from the comment: the SDK does not say which Qt, and the plugin does not depend on it | nothing -- the sentence is gone |
| "may be this is a bug on IDA" (`msvc_rtti.py:1924`, `:1958`) -- IDA accepts a structure type and does not apply it | the parse waits for the analysis, applies the structs again, waits again, and reports nothing | real IDA, row 9.89: a run after the types were deleted is where the second pass shows |
| `method_classifier.py:246` -- a prefix matched as a guess | the class is named after the longest prefix that matches a symbol | a real binary where two prefixes fit |

Everything in this table is also on the list of questions in §7 of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md); this file only says
which of them are still open after round 165.

## 7. What this did to the numbers

| Figure | Round 163 | Round 164 | Round 165 |
| --- | --- | --- | --- |
| tests | 1560 | 1565 | 1572 |
| statements / missed | 5806 / 181 | 5806 / 181 | 5813 / 169 |
| branches / partial | 2338 / 175 | 2338 / 175 | 2340 / 174 |
| coverage | 95% | 95% | 96% |
| `except` handlers never entered (of them silent) | 21 (15) | 21 (15) | 15 (9) |
| silent handlers on the list | 92 | 92 | 98 |
| citations into the SDK, resolved | 1254 | 1257 | 1257 |
| uppercase names of the model accounted for | 269 integers | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) |

Round 163's nine tests are the two of the hygiene rule, the three of
`MAX_BASE_CLASSES` and the four of the tree's callbacks; the fifteen statements
that stopped being missed are those callbacks and `sanitize_name()`'s long-name
branch, which the tests now reach.  Round 164's five are the five answers of the
`constants` check, against a two-file stand-in for the SDK: the scalars agree, a
tuple where the SDK has a number is a disagreement, a model-only name is only
counted, each kind of value has a name, and the two scans partition the model.
Round 165's seven are one per sentence of the plugin's load (six, in
`tests/test_ui.py::TestWhatTheLoadSaysNow`) and the test that the silent-handler
list reads the plugin file; the twelve lines that stopped being missed are the
six handlers and the branches around them, and the total grew by seven
statements: the six warnings, the `SaidOnce` the icon update reads with its `if`
and its `add`, less the two `pass` bodies the warnings replaced.  The last row's 104, which stood for two
rounds, is not a number either the list or the walk reproduces: the row is the
list now, and the list reads `pyclassinformer_plugin.py` too.

## 8. What the gate now holds

`tests/test_hygiene.py` has a third rule, next to "no import nobody reads" and
"the Python the README promises": **no module-level name is defined and read by
nothing.**  Round 164 added a rule outside the suite, in the script that talks
to the SDK: **every uppercase name of the model is accounted for** -- as a
number that agrees, a number that disagrees, a number 9.5 does not have, or a
value that is not a number, which is itself a disagreement when the SDK numbers
the name.  It is a syntax-tree walk over `pyclassinformer/*.py` and
`pyclassinformer_plugin.py`, it counts a read from another module of the package
(by name or through the module) and a name an `__all__` lists, and it was red on
the tree it was written for: `IS_IDA_95_OR_LATER` was the only name it found.
The companion test drives the walk over a snippet it must flag, so the rule
cannot quietly stop seeing things.

Round 165 turned the silent-handler walk towards the file IDA loads: `scan()`
reads `pyclassinformer_plugin.py` besides the package, the entries it needed
there are on the list (`_file_date()` and `_version()` as `fallback`; a previous
load's name, `__del__` and the teardown's two as `cleanup`), and
`test_the_walk_reads_the_file_ida_loads` fails if the walk's answer for that file
and the list ever differ -- so the list cannot shrink back to the package
without saying so.

The two walks this file is made of can be repeated without IDA:

```bash
python3 -m coverage run --branch \
    --source=pyclassinformer,pyclassinformer_plugin \
    -m unittest discover -s tests
python3 -m coverage json -o /tmp/cov.json          # the numbers of §7
```

and the never-run handlers are the `except` handlers whose body lines have no
hit in that JSON -- 15 of them, 9 silent, each on the list of
`tests/test_silent_handlers.py` with a category (that walk reads
`pyclassinformer_plugin.py` as well since round 165, so the file IDA loads is
not a blind spot of the list anymore).
