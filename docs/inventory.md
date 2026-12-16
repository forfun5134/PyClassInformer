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
| `mc_tree.my_dirspec_t.get_attrs()` (`mc_tree.py:142`) | "print additional attributes of the entry. for example, is union? is mapped?" (`dirtree.hpp:146`), as a `qstring` | A folder is a class name and a row is a method name; neither has an attribute the name does not already say.  The answer is `""` -- the *type* the method returns -- and it was an empty `pass` (`None`) until this round (§2) |
| `mc_tree.my_dirspec_t.unlink_inode()` (`mc_tree.py:155`) | "event: unlinked an inode" (`dirtree.hpp:156`) | The SDK's own body is empty -- the only method of the class that has a default -- and this dirspec owns no resource: `inodes` is the line index (an inode *is* its position), `name_index` maps a path to it, and a parse builds a new tree rather than removing entries from this one |
| `mc_tree.mc_tree_t.OnInsertLine()` (`mc_tree.py:483`), `OnDeleteLine()` (`:486`) | "User asked to insert an element" (`py_kernwin_choose.py:333`) and "User deleted an element" (`:342`), answered `(changed, selection)` (`plugins/idapython/examples/ui/tabular_views/custom/choose.py:105-119`) | The rows are the parsed methods and the next parse decides what is there; the chooser sets no `CH_CAN_INS`/`CH_CAN_DEL`, so IDA does not offer the keys.  The answer is the documented "as it was": `(Choose.NOTHING_CHANGED, sel)` |
| `mc_tree.mc_tree_t.OnEditLine()` (`mc_tree.py:504`) | F2 on a cell, because the chooser sets `CH_RENAME_IS_EDIT` ("triggering a 'edit/rename' (i.e., F2 shortcut) on a cell, should call the edit() callback for the corresponding row", `kernwin.hpp:3251`) | This one *is* reachable, and it changes nothing: a name of this tree comes from the binary.  The answer is the same documented pair, not `None` |
| `mc_tree.mc_tree_t.OnRefresh()` (`mc_tree.py:536`) | "The chooser needs to be refreshed." (`py_kernwin_choose.py:387`), not fired: nothing in the plugin asks | `None` is the SDK's own answer -- `return None # call standard refresh` (`choose.py:121-123` of the same example) -- and the rows are built once, in `__init__()` |
| `SymbolVftable`'s constant properties -- `flags`, `flag_names`, `nb_bases`, `bca_skipped`, `bcaea`, `bases`, `paths`, `get_paths_by_offset` and `get_hierarchy_order` (`msvc_rtti.py:1847-1882`) | nothing: this is the "vftable of which only a symbol knows the class (no RTTI for it)" object, and the list, the reports and the comments have to render it next to a real locator | Every one of them answers "not there": `flags`/`flag_names` `""`, `nb_bases` `0`, `bases` `[]`, `paths` `{}`, `bcaea` `BADADDR`.  They exist so that one renderer handles both kinds of row -- `has_rtti = False` (`:1731`) is what tells the surfaces to skip the RTTI lines -- and `SymbolVftable`'s docstring (`:1701-1713`) says so above them |
| `pci_chooser_t.OnInit()` (`pci_chooser.py:336`) | "Initialize the chooser and populate it." -- and "This callback is optional" (`py_kernwin_choose.py:284-289`) | `True` is what both of the SDK's examples return (`examples/ui/tabular_views/custom/choose.py:80-82`, `func_chooser.py:31-35`); the rows of this list are built in `__init__()`, so there is nothing left to populate |
| `msvc_rtti.RTTIStruc.get_members()` (`msvc_rtti.py:1009`) | nothing: it is the model's own abstract classmethod, not a callback of IDA's | the base class of the RTTI structures answers `raise NotImplementedError`, and every structure that inherits it has a layout of its own (`CHD_MEMBERS`, `BCD_MEMBERS` and the rest); `tests/test_rtti.py` walks the subclasses and names them, so a sixth class without `get_members()` fails the suite before the base's `raise` could ever be reached |

The twelve bodies §9.1 finds doing nothing are all in this table: the eight
properties of the symbol-only stand-in (one row), `get_attrs()`, `unlink_inode()`,
`OnRefresh()` and `OnInit()`.  The other four rows are here because a reader
asks the same question of them: the three row callbacks, which answer the
documented pair rather than `pass`, and `get_members()`, the package's one
`raise NotImplementedError`.  A body §9.1 lists without a row here, or a
`raise NotImplementedError` added to the package without one, fails
`tests/test_docs.TestTheFourLists` (round 246).

Each of the twelve either answers the documented type or says in its docstring
why the empty answer is the right one; the three row callbacks answer the pair
the SDK's own example returns.

## 2. Where the code (or the model) answered the wrong thing

Four sites returned a value no SDK line documents, one model constant said
something the SDK does not, two measured a string the way the SDK does not, one
accepted a flag as a version, one promised a save it had not checked, and one
defaulted an option to the opposite of its default.  All of them are fixed; the
tests name the SDK line, or the rule the code states itself.

| Site | What was wrong | SDK | Fixed by |
| --- | --- | --- | --- |
| `tests/mock_ida/ida_kernwin.py` `Choose.NOTHING_CHANGED`/`ALL_CHANGED` | They were `(0,)` and `(1,)` -- the *tuples the examples return* -- so the plugin's own `(Choose.NOTHING_CHANGED, )` (`mc_tree.py:468`, `pci_chooser.py:354`) was a tuple inside a tuple and no test could tell it from the right answer.  `SELECTION_CHANGED` was missing | `NOTHING_CHANGED 0`, `ALL_CHANGED 1`, `SELECTION_CHANGED 2` (`py_kernwin_choose.py:101-104`) | the three scalars, and `test_ui.py` asserts them |
| `mc_tree.my_dirspec_t.get_attrs()` | `None`, not a string | `qstring get_attrs(inode_t)` (`dirtree.hpp:146`) | `return ""` |
| `mc_tree.mc_tree_t.OnInsertLine/OnDeleteLine/OnEditLine` | `None`, not the documented pair; `OnEditLine` can be reached through `CH_RENAME_IS_EDIT` | `(Choose.ALL_CHANGED, n)` / `(Choose.NOTHING_CHANGED, )` (`choose.py:105-128`) | `(Choose.NOTHING_CHANGED, sel)` |
| `mc_tree.mc_tree_t.OnSelectionChange()` | unpacked `dirspec.get_name_idx()`, which answers `None` for an inode that is not an entry: a `TypeError` inside a UI callback | `get_name()` "return false if the entry does not exist" (`dirtree.hpp:133-137`) -- the Python side answers `None` | the guard, and a test that a selection with no entry changes nothing |
| `tests/fakepe.py` type-descriptor allocation | sized `header + len(mangled) + 1` -- characters -- and then wrote `mangled.encode("utf-8")` -- bytes, so a name outside ASCII was written past the block it had reserved and read back cut (`.?AV日本語ク` for `.?AV日本語クラス@@`) | a type descriptor's name is a `char[]` and `write_string()` measures bytes | `+ len(mangled.encode("utf-8"))`, and `test_outside_ascii` |
| `pci_port.MAX_NAME_LENGTH` | compared with `len(name)`, a count of *characters*, while `MAXNAMELEN` bounds a `char` array: a 300-character Chinese name is 900 bytes and no `char[512]` holds it | `MAXNAMELEN` 512 "with the trailing zero" (`name.hpp:26`) | `name_too_long()`, and the refusal sentence says bytes |
| `pci_port.document_problem()` / `document_from_report()` version | both took any `int` as a version, so `"format_version": true` passed as version 1 -- `True == 1` and `True > FORMAT_VERSION` is false.  The row numbers are guarded with `isinstance(..., bool)` for exactly this reason, "a flag is not an address"; the version was not | `FORMAT_VERSION` is a number this module writes and compares (`pci_port.py`, `pci_report.py`) | `is_a_version()`, and `test_port_file_checks` |
| `ida_compat.apply_member_types()` | it ended with `_save_tinfo(tif, info.name); return True`: the answer of the save was dropped, so a type IDA refused to keep read like a kept one (round 195) | `set_named_type()` answers a `tinfo_code_t` (`typeinf.hpp:4073`), and `_save_tinfo()` already turns that into a bool | it returns what the save answered, and `test_ida_compat.py` `test_a_save_that_is_refused_is_what_the_answer_says` makes the save refuse.  Every caller ignores the answer on purpose: no offset, name or report depends on how a structure is rendered, which is what the docstring promises |
| `msvc_rtti.hierarchy_from_types()` and the JSON's `hierarchy_from_types` | the base class *names* of a class type were printed as the type holds them, and a type can hold one name twice: the note, the dump and the JSON said `Dog -> Animal -> Animal -> Beast` -- a chain that visits one class twice -- while the port file had dropped the repeat since the names it composed were matched against a vftable -- and the tree agreed only because the folder refuses a second entry of one name -- so one run gave four accounts and two answers (round 271; the row of §10 that said a repeated base name was a shape the corpus did not have is what found it) | `base_class_names()` answers one name per base class *member*, and the offsets the members carry are dropped when the names are taken, so the repeat says nothing the sentence can show | `base_names_once()`, which the note, the dump and the comment (`hierarchy_from_types()`), the JSON and the tree all pass the names through; `col.type_bases` is the record and keeps what the type holds |
| `pyclassinformer.run_pci()`'s fallbacks | nine `getattr(config, "name", <default>)` calls, and one of them -- `annotate` -- defaulted to `False` while `pci_config.annotate` is `True`: a caller handing the function a plain object got no comments, and nothing said why (round 196) | the option's own default is written once, in the `pci_config` class (`pci_config.py:82-145`), which is what `pci_config()` builds and what the dialog shows | the fallback is `True`, and `tests/test_hygiene.py` `TestTheOptionFallbacks` compares every fallback in the package with the class: a second answer to "what is it when nobody says" now fails the suite |
| `pci_port.collect()`'s vftable row | a run whose end check raised says so in the report (`structure_check_failed`, and the slot per vftable), and the port file *converted* from that report marks the row `complete: false` -- but the file `collect()` **saved** from the same run said `complete: true`: the module's own words are that a method list counts as complete only when neither the walk nor the end check stopped, and the saved row read only the walk.  So the plan of the saved file matched two vftables (`2 by class name`) that the report of the same run refused, and a list whose tail may belong to the next structure was named (round 272) | the run records both reasons per vftable -- `msvc_rtti.walk_stopped()` and `msvc_rtti.end_check_unchecked()` -- and the two documents built from one database (`collect()`, `document_from_report()`) disagreed about `complete` because only the second read the second reason | `vftable_record()` writes `end_check_failed_at` beside `walk_stopped_at`, takes `complete` from both, and `document_from_report()` writes the same address instead of dropping the report's dict: the two documents of one database now agree field by field, and `_not_whole_text()` refuses a row in the words of the reason it was refused for ("may include slots that belong to the next structure (its end check raised at 0x...)", not "is short (it stopped at an unknown slot)") |
| `mc_tree.mc_tree_t` and the name of a vftable row | a class with **two** vftables whose hierarchy the parser had to ignore (a base class array that is not mapped) had both of its rows called ``vtable__Derived``: a folder answers -1 for a name it already holds, and `add_item()` adds the row only when that answer is not -1 -- so the second vftable was in neither the folder nor the tree's own list, and nothing said so, while the dump, the JSON, the CSV and the result list all had two rows for the class (round 273; round 272 had already built this database to ask the *port file* what it does with an unmapped base class array and found it right, and the tree was not part of that question) | the name of a subobject's row came only from the base class the hierarchy names (``vtable__Derived for Base2 (+0x8)``), and a hierarchy that could not be read has no base class to name | the row carries the offset when there is no base class to carry instead (``vtable__Derived (+0x8)``), so one vftable is one row whatever the hierarchy says; `test_ui.py` holds the invariant on the ordinary fixture and `tests/test_the_missing_shapes.py` builds the shape |
| `pci_annotate.subobject_name()` | The comment of a subobject's vftable named the **deepest** class of its hierarchy path.  A path runs from the complete object down to the deepest base and the offset of a subobject accumulates down it, so in a diamond ``R`` sits at ``+0x8`` and the ``Top`` inside ``R`` sits there too: the comment said ``subobject: Top at +0x8`` about a vftable the dump, the list's ``Hierarchy`` cell, the CSV's ``Owner``, the JSON's ``owner`` and the Method Classifier's row (``vtable__D for R (+0x8)``) all gave to ``R``.  Every fixture had a path two deep, where the last entry *is* the subobject's class, so the five surfaces agreed on every test and the disagreement could only appear on a shape the corpus could not build (round 274; the fixture builder is part of this round -- it wrote ``numContainedBases`` 0 for every entry after the class and put a repeated base at its first occurrence's offset, an array no compiler writes) | the rule the other five surfaces already kept: the owner of a subobject's vftable is the *shallowest* base class that sits at the vftable's offset | the path is scanned from the class down and the first entry whose ``mdisp`` is the offset answers, so a two-deep path answers as it always did and a diamond answers ``R``; the last entry is still the answer when no entry names the offset (a damaged array) |
| `pci_annotate._subobject_owner()` and `subobject_name()` | The comment of a vftable **inside** a virtual base named the base inside it.  `_subobject_owner()` answers the shallowest entry whose `mdisp` is the vftable's offset, and a virtual base never names an offset: in `V2 : P` the entry that names `+0x18` is `P`, so the comment read `subobject: P at +0x18` about the vftable of `V2` -- the one the dump's title (`vftable of V2`), the list's `Hierarchy` cell (`V2: P`), the CSV's `Owner`, the JSON's `owner` and the tree's row (`vtable__D for V2 (+0x18)`) all give to `V2` (round 276) | the class whose subobject *starts* at the offset: for a path with a hop, the deepest hop is that class, and its own vftable is the first offset of the class that carries a path through it (a base inside it with a vftable of its own sits at a later offset, where the `mdisp` rule is right) | `_subobject_owner()` takes the class's paths and answers the deepest hop when the vftable's offset is the first one that carries a path through it, and the shallowest `mdisp` otherwise; the comment says `subobject: V2 at +0x18`, and a base inside the base at a later offset keeps its own name |
| `msvc_rtti.RTTIBaseClassArray.fix_offset_final()` | A class with **two virtual bases** reported one of them.  The virtual-inheritance table (`vi_offs`) held *one path per offset*, and the code that handed a path to the next vftable of the class handed the *same* first path to every vftable after it: `D : virtual V1, virtual V2` read `D: V1` on the dump, the list's `Hierarchy` cell and the CSV, the JSON's `hierarchy` carried one path, `V2` -- an entry of the base class array -- appeared on no surface at all, and the vftable at `+0x18`, which is `V2`'s subobject, was named `V1` by the dump's title, the list's `Owner`, the CSV, the JSON's `owner`, the Methods Classifier's row (`vtable__D for V1 (+0x18)`) and the comment (`subobject: V1 at +0x18`).  No fixture had a virtual base at all -- the image builder could not write one, and the note in `tests/test_inheritance.py` said so -- so nothing in the corpus could disagree (round 275; the builder writes a virtual base now, with the `mdisp`/`pdisp`/`vdisp` triple MSVC writes on x64: `mdisp 0`, the vbptr, the vbtable slot) | the answer is in the base class array, not in the order the vftables are scanned: the class's own vftable carries every virtual base of the object, and the n-th virtual base of the array owns the n-th of the *last* vftables, because MSVC lays the virtual bases out at the end of the object | `fix_offset_final()` reads both from the array -- the class's own offset, then `len(col_offs) - hops + hop` -- and answers `-1` for any other vftable, so nothing is remembered between the vftables of a class and the scan order cannot change the answer; `is_path_added()` keeps one copy of a path per offset, and the `vi_offs` table (and the method that keyed it) is gone |
| `msvc_rtti.RTTIBaseClassArray.vi_hop()` and `fix_offset_final()` | A **virtual base that has a base class of its own** lost its vftable.  The path of a vftable runs from the class down to a *leaf* entry, and the hop was read from the path's **last** entry -- which is the virtual base only while it is a leaf.  In `V2 : P` inside `D : virtual V1, virtual V2` the path is `D -> V2 -> P`, and `P` is a plain entry (`pdisp` -1) whose `mdisp` is `V2`'s offset, the only place that offset appears in the array because `V2`'s own entry says 0; so the path was slotted as if `P` were the hop, landed on the vftable of `V1`, and the vftable at `+0x18` kept **no** hierarchy at all -- the parser printed its own `paths list ... is empty` warning about a layout a compiler writes, the dump's `hierarchy:` line and the list's cell were blank, and `V1`'s row carried `V2`'s path.  No fixture had a base inside a virtual base (round 276; the builder could not place one either -- see `tests/fakepe.py`, the fifth item of a base tuple) | the hop belongs to the **deepest entry of the path that has one**, not to the last entry: a path below a virtual base is carried by that base's subobject, which is the class whose vftable sits at the slot the array gives it | `vi_hop()` takes the whole path and picks the deepest entry with `pdisp >= 0`, so `D -> V2 -> P` answers with `V2`'s hop and joins the vftable at `+0x18`; the row, the hierarchy line, the CSV, the JSON and the tree agree with the dump, and the warning is silent.  With the last entry deciding it, five of the seven image tests of the new fixture fail |
| `msvc_rtti.RTTIBaseClassArray.vi_offsets()`, `fix_offset_final()` and `pci_utils.get_col_bases()` | A **virtual base with two vftables of its own** had three of them read wrong.  The rule of round 275 gave a class's virtual bases the *last* vftables, one per hop -- true only while every hop has one vftable.  In `V2 : A, B` inside `D : virtual V1, virtual V2` the subobject of `V2` at `+0x18` holds `A`'s vftable there and `B`'s at `+0x20`, so `D` has four vftables and its array two hops: `V1` took `+0x18` and `V2` took `+0x20`.  The parser printed its "paths list ... is empty" warning about `V1`'s vftable, whose row read `D` with an empty hierarchy on the dump, the list and the CSV; `+0x18` was named `V1` and `+0x20` was named `V2` by the dump's title, the list's `Owner`, the CSV's `Owner`, the JSON's `owner`, the Method Classifier's row and the comment, while the array says `A` sits at `+0x18` and `B` -- a class with a vftable of its own -- at `+0x20` (round 277; a hop had never had two vftables in any fixture) | where a *subobject starts* is the only thing the array states: a base inside a virtual base gives its `mdisp` (the offset of its parent, which the parent itself never states), so a hop's own vftable is the **first** vftable its subobject holds, and the vftable a plain base states is its own | `vi_offsets()` answers one offset per hop -- the smallest `mdisp` claimed inside it, else the smallest unclaimed offset -- and `fix_offset_final()` reads it; `get_col_bases()` slices a path at the start of the subobject it belongs to, so a base inside the hop keeps its own row, and `_subobject_owner()` names the class at that start, so the comment and the other five surfaces agree row by row.  Since a class's array is parsed once per vftable, each copy carries the class's offsets (`RTTIBaseClassArray.col_offs`) for the comment, which has no parse result to read.  With the old arithmetic seven tests of the new fixture fail |
| `msvc_rtti.RTTIBaseClassArray.vi_offsets()`, `fix_offset_final()` and `pci_utils.get_col_bases()` | A **class whose first base has no vftable** had the vftable behind it named after the wrong class.  ``struct A { }; struct B { virtual void b(); }; struct V2 : A, B { };`` puts ``A`` where ``V2``'s subobject starts and ``B``'s vftable behind it, so ``V2``'s subobject has no vftable of its own: in ``D : virtual V2`` the only vftable there is ``B``'s at ``+0x18``, and ``V2``'s own object has a single vftable, at ``+8``.  The table of the hops (round 277) gave a hop the first vftable its contents *claimed*, so ``+0x18`` read ``V2`` on the dump's title, the list's ``Hierarchy`` cell and ``Owner``, the CSV's ``Owner``, the JSON's ``owner``, the method classifier's row and the comment, and carried ``A``'s path too; the row of ``V2`` itself read ``V2: A, B`` in the column where the comment said ``A at +0x8``, neither of them naming ``B`` (round 278; no fixture had a base without a vftable, and every class of every fixture had its own vftable at 0) | where a subobject *starts*: a hop's own vftable is the vftable at the smallest ``mdisp`` of its contents, and it has **none** when that offset is not a vftable -- the base that declares the method keeps that one.  One vftable holds the whole class only while it is the class's own, at offset 0 | `vi_offsets()` asks whether the hop's start is a vftable, so a hop that starts on an empty base answers ``None``; `fix_offset_final()` keeps the "one vftable holds every path" rule for the vftable at 0 only, so the paths of a class whose only vftable is a base's are the ones that sit there; `get_col_bases()` slices a path whenever the row's offset is not 0, so the column names ``B`` on both rows and the comment, the CSV, the JSON and the tree agree.  With the old rule nine tests fail -- the seven of the new fixture, the unit case of `vi_offsets()` and the comment's |
| `msvc_rtti.RTTIBaseClassArray.vi_hop()`, `vi_hop_positions()` and `fix_offset_final()`, `pci_utils._subobject_start()` and `pci_annotate._subobject_owner()` | A **virtual base inside a virtual base** lost its vftable.  ``struct W { virtual void w(); }; struct V2 : virtual W { virtual void v2(); }; struct D : virtual V2 { };`` puts ``V2``'s own vftable at ``+0x10`` (with ``V2``'s vbtable behind it) and ``W``'s at ``+0x20``, so the array of ``D`` lists two hops -- ``V2``, then ``W`` -- while the class has a single path, ``D -> V2 -> W``, and the vftables of both hops are on it.  ``fix_offset_final()`` asked the *deepest* hop of a path alone, so the row at ``+0x10`` kept no path at all: the dump's title, the list's ``Hierarchy`` cell and ``Owner``, the CSV's ``Owner``, the JSON's ``owner``, the method classifier's row and the comment all named ``D``, and the parse printed its "Dispatching class hierarchy paths" warning for the array (round 279; every fixture so far had one hop per path) | A path is carried by the vftable of **every** hop it crosses, not only by the one it ends in -- and a hop that starts with a plain base of its own hands the vftable at its offset to that base (round 277), so only a hop with nothing plain under it keeps the paths of the bases inside it | ``vi_hop_positions()`` answers every hop of a path (through ``vi_index()`` and ``virtual_bases()``); ``fix_offset_final()`` accepts the path for any of them whose ``vi_offsets()`` spot is the row's offset and that starts with itself (``vi_starts_with_a_base_of_its_own()``, which reads the contents through ``hop_contents()``, the slice ``vi_offsets()`` now shares); and ``_subobject_start()`` and ``_subobject_owner()`` take the deepest of those hops, so the column reads ``V2: W`` and the comment ``V2 at +0x10``.  With the old rule seven of the twenty-two tests fail and five cannot even run, because the two answers they ask for do not exist yet |
| `msvc_rtti.RTTIBaseClassArray.vi_offsets()` and `fix_offset_final()` | A **class that declares no virtual method of its own** lost the path of its only vftable.  ``struct V { virtual void v(); }; struct D : virtual V { };`` has no vftable at 0 -- its object starts with the vbtable -- so the one vftable it has, at ``+0x8``, is the one ``V``'s subobject starts with (``M : D`` is the same object under a plain base).  ``fix_offset_final()`` read a class's single vftable as the class's own and asked the array for an entry that states ``+0x8``: no entry does, a virtual base never states its own offset.  The path ``D -> V`` was refused, so the row at ``+0x8`` kept none at all: the dump's title, the list's ``Hierarchy`` cell and ``Owner``, the CSV's ``Owner``, the JSON's ``owner``, the tree's row and the comment all named ``D``, and the parse printed its "Dispatching class hierarchy paths" warning for the array (round 280; every single-vftable fixture before it was a class with a vftable at 0) | A class whose only vftable is a **virtual base's** has no vftable of its own at 0, so the array's hops decide whether a path belongs to that vftable -- the same ``vi_offsets()`` answer the multi-vftable rule uses -- and the candidates for a hop are every vftable but offset 0, because the class has none there | ``vi_offsets()`` reads the hops' spots from all the vftables instead of the ones after the first, and ``fix_offset_final()`` falls through to the hops when the single-vftable check finds no entry stating the offset.  Nine of the fifteen tests fail without it, and the parse's warning is gone |
| `msvc_rtti.RTTIBaseClassArray.fix_offset_final()` | A **class whose virtual bases hold its only vftables** reported one base's path on the other base's row.  ``struct V1 { virtual void v1(); }; struct V2 { virtual void v2(); }; struct D : virtual V1, virtual V2 { };`` declares no virtual method of its own, so ``D``'s object starts with the vbtable: ``V1``'s subobject -- with its vftable -- at ``+0x8`` and ``V2``'s at ``+0x10``, and the class has no vftable at 0 at all.  The rule that a class's own vftable carries every path of the class read the *lowest* vftable as that one, so the row at ``+0x8`` carried the path of ``V2`` as well: its ``Hierarchy Order`` listed two paths, its ``Hierarchy`` cell read ``V1: V2`` -- a base class ``V1`` does not have -- and the comment, the CSV's ``Owner``, the JSON's ``owner``, the tree's row and the dump's title agreed with both (round 281; every class with two vftables before it had one at 0) | The vftable at **offset 0** is the complete object's and carries every path of the class; a class that has none there has no vftable of its own, so every vftable it has belongs to a virtual base and the array's hops decide which path sits on it -- the same answer the hops give for a class that does have one at 0 | ``fix_offset_final()`` asks ``col.offset`` instead of the lowest offset of the class, so a vftable that is not at 0 is never taken for the complete object's.  Five of the fourteen tests fail without it |
| `msvc_rtti.RTTIBaseClassArray.fix_offset_final()` | A **plain base that has a virtual base of its own** lost its row.  ``struct W { virtual void w(); }; struct B1 { virtual void b1(); }; struct B2 : virtual W { virtual void b2(); }; struct D : B1, B2 { };`` states ``B2`` at ``+0x10`` -- ``B2``'s own vftable sits there -- and ``W`` at ``+0x20``, so ``D`` has three vftables.  Only the *leaf* of a path was asked where it sits, and ``B2`` is the entry in the middle of ``D -> B2 -> W``, so the row at ``+0x10`` kept no path: its ``Hierarchy`` cell, ``Owner`` in the list, the CSV and the JSON, the tree's row and the comment all named ``D``, and the parse printed its "Dispatching class hierarchy paths" warning while the array states exactly where that vftable is (round 282) | A base that states its own offset -- ``pdisp`` -1, ``mdisp`` the row's offset -- carries the vftable there whether it is the leaf of the path or an entry in the middle of it; a base that states *another* offset carries nothing, and a base that states none joins the virtual base it lives under only when the path crosses one | ``fix_offset_final()`` asks every entry of the path for its offset before the leaf and hop rules, and the leaf's fallback to the hop's spot now applies only to a leaf that states no offset of its own -- ``V2 : A, B`` keeps the path of ``B`` off ``V2``'s vftable.  Seven of the fourteen tests fail without it |
| `msvc_rtti.RTTIBaseClassArray.fix_offset_final()` | A class with **a virtual base and plain ones at once** left a base out of its own row.  ``struct V { virtual void v(); }; struct B1 { virtual void b1(); }; struct B2 { virtual void b2(); }; struct D : virtual V, B1, B2 { };`` lays the plain bases out first -- ``B1``'s subobject takes the vftable at 0, ``B2``'s its own at ``+0x8`` -- and the virtual base last, at ``+0x10``, while its array entry comes first as a hop.  The rule that a path crossing no hop stays on its own subobject's vftable was answered *before* the rule that the vftable at 0 is the complete object's, so ``B2``'s path never reached the row at 0: the list's ``Hierarchy`` cell of the class's own row read ``D: V, B1``, ``Hierarchy Order`` listed two paths, and the dump's hierarchy line agreed, while the array states ``B2`` at ``+0x8`` (round 283) | A path that crosses no hop belongs to the vftable of its own subobject **and** to the class's own at 0, which carries every path of the class -- but only when the class has a virtual base at all: without one, each path is on its own subobject's vftable and the complete object has no row of its own beyond the first subobject's | ``fix_offset_final()`` asks the complete-object rule before the plain-path one, guarded by ``virtual_bases()`` so that ``D : L, R`` -- a diamond of plain bases -- keeps each path where it sits.  Six of the twenty-one tests fail without it, and ``TestAVirtualBase``'s ``M : B1, virtual V1`` case had pinned the old answer, ``M: V1``, which is now ``M: B1, V1`` |
| `fakepe.RTTIImage._layout()` (the model) | The fixture of a **virtual base shared by two bases** was a shape no compiler writes.  ``struct W { virtual void w(); }; struct B1 : virtual W { virtual void b1(); }; struct B2 : virtual W { virtual void b2(); }; struct D : B1, B2 { };`` has **one** ``W`` subobject, so MSVC writes ``D, B1, W, B2`` into the array of ``D``; the builder expanded each base's own hierarchy and wrote ``W`` twice, with the second entry at an offset no vftable of ``D`` sits at.  Every round that asked what a virtual base does in a class with several vftables had to fake the array by leaving the base out of one of the two classes, and the double entry was invisible only because no fixture asked for it (round 284) | A virtual base is a single subobject of the complete object, so it is listed once however many of the class's bases derive from it -- and ``numContainedBases`` counts the entries that are left, because the parser unwinds a path with it | ``_layout()`` reads the walk it made as a tree, keeps the first entry of each virtual base, recomputes the count of every entry and flattens it again (``_subtree()``, ``_without_repeats()``, ``_flatten()``, ``_listed_once()``); the dropping is per class, so ``B1`` and ``B2`` keep their own ``W``.  Five of the seven tests of ``VI_SHARED_CLASSES`` fail without it |
| `msvc_rtti.RTTIBaseClassArray.parse_bca()` | A **base class array whose counts disagree** took the whole hierarchy of the class with it.  The unwind that closes a path kept one counter per *count*, in a dictionary keyed by the number itself: an array MSVC writes never collides -- an entry's count is one more than the sum of the counts of the entries it contains -- but a patched, half relocated or mis-read array gives an ancestor and one of its bases the same count, and popping the base then deleted the ancestor's counter as well.  The update of the new tail raised ``KeyError``, ``parse_bca()`` is a generator the parse runs under one ``except``, so *every* vftable of the class lost its paths: the three rows of ``D`` read ``D`` with an empty hierarchy, and the only word about it was ``parsing the class hierarchy of D at 0x1400032b0 failed (1)`` -- the string of the ``KeyError``, which names neither the array nor the count (round 285) | The counter belongs to the **entry of the path**, not to the number: ``processed`` is one list in step with ``curr_path``, so two entries that state the same count keep two counters and no array can make one delete the other.  An entry that the array gives more entries than its own count claims is a contradiction no MSVC array holds, and it is said once per array; a count that is too large, or zero for the class itself, closes a path early or late without contradicting the walk, and the paths are read from the array as it stands | ``fakepe``'s ``bad_counts`` writes the patched counts into an image; ``harness.VI_SHARED_CLASSES`` with ``D``'s count put to ``1`` is the smallest form, and three of the six tests of ``TestAnArrayWhoseCountsDisagree`` fail without the list, at both widths.  The §10 row that said the unwind could meet a damaged array is a guard now: with one counter per entry the pop is always owed |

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
| `msvc_rtti.RTTIBaseClassDescriptor.short_flags` | zero references; `flags_to_short()` is still the CHD's own line (`msvc_rtti.py:1141`) and a test's | call-graph walk |
| `ida_compat.IS_IDA_95_OR_LATER` | read by nothing but the test that asserted its value; the flag it describes is asked of the module itself (`XREF_EXACT = getattr(...)`, `ida_compat.py:214`) | call-graph walk |
| `pci_utils.ida_9_or_later` (round 162) | the same shape: a snapshot of a version that the code asks the module for | call-graph walk |
| `rtti_parser.run(icon)` (round 166) | the icon is read by the chooser and the tree, which `run_pci()` passes it to itself; no line of `run()` ever read it | the parameter walk of §9 |
| `rtti_parser.prepare(force)` (round 166) | the per-database context is rebuilt on every call -- that is what makes a run after a rebuilt database work -- so `force` could not have meant anything | the parameter walk of §9 |
| `pci_report._addr(ea, u)` (round 166) | `hex()` writes the same number for both pointer widths, and no caller passed `u` | the parameter walk of §9 |
| `lib_classes_checker.does_class_match_regex_ptns(name, ptns)` (round 166) | the patterns are compiled once in `__init__()`; `ptns` was the former per-call API's argument | the parameter walk of §9 |
| the `try`/`except` around `data.decode("utf-8", "replace")` in `RTTITypeDescriptor.__init__()` (round 169) | `bytes.decode()` with `errors="replace"` cannot raise on the bytes -- only a bad encoding *name* would, and the name is a literal -- so the handler was unreachable, and the coverage walk said so (it was one of the 15) | the "never entered" walk of §7 and the `except` census of `tests/test_inventory_check.py`'s sibling, `tests/test_silent_handlers.py` |
| `msvc_rtti.RTTICompleteObjectLocator.get_refeas()` (round 191) | zero references -- not in the package, not in a test, not in a document; a COL's own `refeas` is read by `rtti_parser.get_refeas()` (``msvc_rtti.py:2003``) and by `method_classifier.get_ref_funcs()`, and both are answerable | the "no measured line" walk of §7 -- and it is the walk's lesson: the call-graph walk cannot see it, because `RTTIStruc.get_refeas` has the same name and that walk matches bare names |

Removing the three of this round took 13 lines with them and shifted every
citation below them; the `file.py:NNN` citations in the docs were moved by the
same count, and §7's coverage figures were re-measured rather than adjusted.

Round 169's fifth removal is the first one the *coverage* walk found rather than
the parameter or the call-graph walk: a handler that no input can enter is dead
code that looks like care, and `data.decode("utf-8", "replace")` documents that
it cannot fail.

Round 191 came at the same question from the other end.  Instead of asking *who
names this*, it asked *did any measured line ever execute this body*: the
coverage JSON of a full run says which lines ran, a syntax tree says which
definition each line belongs to, and a definition whose every statement line is
unmeasured is one no run has taken.  The answer was **ten**, and the list is
worth reading: `ida_compat.SaidOnce.__len__`, `ida_compat.StructInfo.__repr__`,
`mc_tree.my_dirspec_t.update_parent_dir`, `mc_tree.my_dirspec_t.rename_inode`,
`msvc_rtti.RTTIStruc.get_members`, `msvc_rtti.RTTICompleteObjectLocator.get_refeas`,
`pci_chooser.export_action_t.update`, `pci_chooser.pci_chooser_t.OnClose` and
`pyclassinformer_plugin.pci_plugin_t.exec_pci_action.activate`/`.update`.  One
was dead code (the row above); nine were right, and ten tests call them now
(two in `tests/test_utils.py`, one in `tests/test_rtti.py`, three in
`tests/test_ui.py`'s `TestWhereTheEntriesAre`, four in its
`TestThePathsNoRunHadTaken`), with thirteen more tests of that round taking the
paths around them -- the dirspec's index, the chooser's `CH_MULTI` list form,
`item_name()`'s fallback, `get_ref_funcs()`'s xref branch, and the three report
answers only one kind of database gives (a processor that is not x86, a database
with no input file, a row built without the utils of a run).

The measurement is a command now, so it cannot go stale in silence:

```bash
python3 -m coverage run --branch \
    --source=pyclassinformer,pyclassinformer_plugin --data-file=/tmp/cov.dat tests/run_tests.py
python3 -m coverage json --data-file=/tmp/cov.dat -o /tmp/cov.json
python3 tools/inventory_check.py executed --coverage /tmp/cov.json   # 0, and exit 0
```

It answers **0** on this tree (row of §7); a definition whose body no line
reaches is either dead code for a row above or a test nobody wrote.

## 4. Defined, and reached by a test only

These are *not* dead: each has a caller, and the caller is a test or IDA.  The
list is here so that a reader who greps for a name and finds only `tests/` knows
that this is the decision and not an oversight.

Round 163 wrote it by hand and it had nine rows; round 167 made the call graph a
walk and it has **fifty-two** -- twenty chooser callbacks, three dirtree
callbacks, four `activate()` handlers, `updated_actions()` and
`ready_to_run()` of the UI hooks, seven methods Python calls by protocol, and
sixteen seams the tests are the only caller of.  The table is §9.6, written by
`python3 tools/inventory_check.py counts --update`, and it replaces the hand
list that stood here.  Two rows are worth reading twice:

* `can_use_qt()` and `get_qver()` are called by nothing but their own test, and
  the row in §9.6 is the whole of their documentation.  They stay because
  deleting them deletes the only check that a session without Qt answers
  `False` and `(0, 0)` -- a path the plugin takes on every IDALib run.
* the three Qt helpers that walk a widget (`get_widget()`) and the two
  `get_hierarychy*()` helpers are the seam of a test *by design*: the first is
  how §5's `max_try=100` is held, the second carries a historical spelling so a
  caller written against an older release still works
  (`test_backwards_compatible_helpers`).

The rule the gate enforces (§8) is about *constants*, where no caller can exist
by definition.  A function reached only by a test is listed, not deleted: the
alternative removes the only test of the code path it exercises.

## 5. Hard-coded numbers

Each is a bound on something a corrupt or enormous database could otherwise make
the plugin do.  The column says what happens *at* the bound.

| Literal | Site | Bounds | At the bound | Test |
| --- | --- | --- | --- | --- |
| `240` | `mc_tree.MAX_FOLDER_NAME` (`:64`) | the name of a tree folder | the name is cut to 240 characters and a `+<8 hex>` digest of the whole name is appended, so two long names cannot share a folder; `sanitize_name()` says so (`:67-94`) | `test_ui.py` `test_a_long_name_is_shortened_but_stays_unique`, `test_a_long_name_with_a_separator_does_not_meet_its_twin`; round 226: `test_a_name_of_exactly_the_limit_is_kept_whole` holds the edge -- a name of exactly 240 characters is kept, and the comparison could be `>=` without any test noticing, because `name[:240]` of a 240 character name is that name and the digest is only appended to a name that changed, which is why that mutation is provably the same and not a gap |
| `8192` | `pci_utils.get_vtbl_methods(max_entries=8192)` (`:279`) | the slots read from one vftable | the walk stops and reports `{"slot","value","reason":"limit","max_entries"}`, and the report line says "cut at 8192 slots" (`msvc_rtti.py:609`) | `test_utils.py` (the `max_entries=1`/`=2` cases), `test_report.py` |
| `8192` | `pci_utils.utils.get_strlit(max_len=8192)` (`:518`) | the bytes of one mangled class name | the string is not returned and the warning says how long it was and what it dropped | `test_utils.py` `test_a_string_longer_than_the_limit_is_reported` |
| `8192` | `pci_utils.utils.get_strlen(max_len=8192)` (`:558`) | the same, for the length | `None`, as above | the same test, and round 226: `test_utils.py` `test_the_byte_wise_scan_reads_no_byte_past_the_cap` counts the reads -- the scan stops *before* the byte at the limit, and `<=` would read one more without changing the answer |
| `0x4000` | `msvc_rtti.MAX_BASE_CLASSES` (`:69`) | the `numBaseClasses` of a hierarchy | the hierarchy is refused with the count in the warning ("16385 entries") and the class is reported without bases | `test_rtti.py` `TestTheHierarchyCount` (this round -- the bound had no test and no mention in the docs); round 226: `test_the_count_at_the_bound_is_accepted` holds the upper end, exactly `0x4000` |
| `100` | `qtutils.get_widget(max_try=100)` (`:85`), `get_qmain_window()` (`:106`) | how many parents are walked up a widget | the walk ends and the caller gets `None`, which "the widget is not there" already means | `test_qtutils.py` drives the walk with `max_try=1/2/3`; round 227: `test_qtutils.py` `test_the_main_window_walk_has_its_own_limit` drives the *second* copy of the default, `get_qmain_window()`'s, through a chain of fifty |
| `"1.1"` | `pci_report.PLUGIN_VERSION` (`:71`) | not a bound: the version written into every report and port file, printed by the load's identity line (`pyclassinformer_plugin._version()`, `pyclassinformer_plugin.py:179-186`), and (round 183) the `version` of `ida-plugin.json` | -- | `test_report.py`; the manifest is compared with the constant by `test_hygiene.py` `TestTheManifest` (round 184: this row named a `get_version` the plugin never had) |
| `4` | the base-class array's stride (`msvc_rtti.py:1224`, `:1544`) and the COL `offset` fallback (`pci_utils.py:742`) | the size of an **RVA**: a base-class-array entry is a 4-byte relative address in both bitnesses -- that is why the stride is 4 and not `u.PTR_SIZE` -- and `RTTICompleteObjectLocator::offset` is 4 bytes into the struct | an 8-byte stride on x64 would read the array two entries at a time and invent base classes that are not there | `test_rtti.py:531` -- a class with two vftables answers `[0, 8]`, which is the stride of two 4-byte entries seen through `u.x64`; round 227: `test_rtti.py` `test_the_base_class_array_is_four_bytes_a_base_class` holds the *size* the structure is applied with (`4 * nb_classes`), which the map `collect_struct_eas()` builds was never compared with -- moving this 4 alone left every test green |
| `3` | `pci_utils.py:588` (`(colptr & 3) == 0`), `msvc_rtti.py:1548` (`parse_bca()`), `:2196` (`parse()`) | the two low bits an address the parser accepts must not have: a vftable's `pmeta` pointer, the COL of a vftable and a base-class descriptor all point at a 4-byte-aligned structure, and an RVA that lands anywhere else is a mis-read, not a candidate | a candidate whose address is not dword aligned is refused, not read | `test_utils.py:447-453` (`is_vtable()` refuses the COL pointer and the next slot); round 225: `test_utils.py` `test_the_alignment_mask_is_the_two_low_bits` is the one that holds *which* mask -- a locator pointer ending in `4` is still one, ending in `2` or `1` is not -- because moving `& 3` to `& 7` left the older test green (a pointer ending in `2` fails both).  The two inlined copies in the parser can only be exercised negatively, a locator that moved four bytes cannot be read, and both of them do go red |
| `8` | the bit-to-byte unit of a member offset: `ida_compat.py:342` (`base_class_names()`), `:1056-1057` (`_create_struct_typeinf()`), `:1118` (`_existing_struct_matches()`), `pci_utils.py:629` (`get_moff_by_name()`) | not a bound: a member offset in the type system is a **bit** count (`typeinf.hpp:5468`, "member offset in bits"; `:3731` says the same of the `udm_t` a hook is handed), so the byte offset this code wants is that number over `8` | -- a fact of the type system, and the compiler's own unit: a wrong 8 would put every member of an `RTTI*` structure on another byte, and the parser reads those four dwords to decide what a vftable is | `test_utils.py` `test_a_member_offset_comes_from_soff_or_from_bits` drives both paths (`member_t.soff`, which is already bytes, and the `udm_t.offset` fallback) |
| `100`, `10` | `ida_compat.get_ida_version()` (`ida_compat.py:174`) | the two decimal digits of `IDA_SDK_VERSION`, which the header writes as one number: `950` is IDA 9.5 (`pro.h:36`) | the major is `ver // 100` and the minor `(ver % 100) // 10`, so 950 answers ``(9, 5)`` and 240 answers ``(2, 4)``; the kernel-version string is the fallback for a build whose SDK number is not there | `test_ida_compat.py:59` compares the tuple for five versions, including the two-digit minor the division is for |
| the nine column widths | the tree's column list (`mc_tree.py:34-44`) | presentation: the width of each column of the Method Classifier's tree | nothing -- a width is the chooser's layout, and no reader depends on it; the *types* of the nine columns are the `chcol()` calls beside them, which round 194 resolved once for both choosers | no test reads a width (a test that did would freeze a layout IDA is free to change); `test_ui` reads the titles, which is what a caller sees -- round 225 moved `EA`'s width from 15 to 14 and every test stayed green, which is what this cell claims |
| `0xffffffff`, `0x80000000` | `pci_utils.to_signed32()` (`pci_utils.py:592-593`) | not a bound: an RVA is a **signed** 32-bit offset from the image base, so a value with the high bit set is a negative displacement | without the sign extension every such reference would land past 4 GB and be dropped | `test_utils.py` `to_signed32(0x80000000) == -0x80000000` |
| `5` | `MAX_WARNINGS` in two modules (`pci_port.py:248`, `method_classifier.py:214`) | how many failures of one kind a run *prints*, before the rest is a count | the rest is said once as "and N more" (`pci_port.py:2662`, `method_classifier.py:555-564`); nothing is hidden | `test_port.py:2335` counts the lines it prints; `test_ui.py:3301` drives the classifier's counter -- and round 227: that test derived every figure from `mc.MAX_WARNINGS`, so the classifier's copy of the 5 was the one site nothing compared with a number; the test now says 5, 8 and "and 3 more" itself |
| `78` | the rule above a class's dump (`msvc_rtti.py:2561`, `:2563`, `:2580`) | presentation: three copies of one width, in the tree dump's header | nothing -- the width is cosmetic and no reader depends on it | no test reads it (a test that did would freeze a cosmetic choice) -- round 225 moved the `78` to `60` and every test stayed green |
| `920` | `qtutils._import_qt()` (`qtutils.py:60`) | not a bound: IDA **9.2** is the version that began shipping PySide6, so it decides which binding is tried first | the other binding is still tried as a fallback, so a wrong guess costs one failed import | `test_qtutils.py:124` (`(919, "pyqt5")`, `(920, "pyside6")`) |
| `128` | `qtutils.dark_mode_checker_t._is_dark_mode(threshold=128)` (`qtutils.py:285`) | the luminance below which every channel of a widget's background counts as dark | a widget at exactly `0x808080` is *not* dark (`:298`); the caller may pass its own threshold | `test_qtutils.py:289-301` (black, white, each primary, `0x7f7f7f`, `0x808080`) |
| `0xffffff`, `>> 16`, `& 0xff` | `qtutils.py:294-297` | not a bound: the byte order of a Qt `QRgb` (`0xAARRGGBB`, alpha dropped) | -- a fact of Qt's packing, quoted in the method's docstring (`:285-291`) | the same `test_qtutils.py` cases: a wrong byte order would call red dark and blue light |
| `1` | `pci_config.EXPORT_VERSION` (`:37`) | not a bound: the version of the record that remembers the export folder (`remember_export()`, `:302`) | a record of another version, or none, is not read: the dialog starts where IDA puts it and one warning names the version -- `export_dir()` (`:291-293`) | `test_utils.py` `test_a_record_of_another_version_is_refused`, `test_a_record_without_a_version_is_refused`, `test_the_record_says_what_it_is` |
| `3` | `pci_annotate.MAX_ROLES` (`:52`) | how many roles one function comment lists, before the rest is only a count | the rest is folded into "and N more" (`:548-550`), so a shared MFC/STL method cannot write hundreds of class names into one comment | `test_annotation.py:1300` -- six classes on one method answer three and "and 3 more"; round 226: `test_annotation.py` `test_exactly_the_limit_is_listed_in_full` -- three classes are three names, which is the edge `>=` would move |
| `7` | `pyclassinformer_plugin.ENTRY_COUNT` (`:120`) | how many menu entries one load registers: its own, the three port ones and the three export ones | the banner and the report compare the entries that are there with it (`:344`, `:700`), so a module that will not import is *missing* and not invisible | `test_ui.py` `test_entries_that_cannot_be_put_back_are_said_to_be_missing` ("Only 6 of the 7 entries ...") |
| `1000`, `10` | `pyclassinformer_plugin.WATCH_INTERVAL_MS` (`:412`), `WATCH_LOOKS` (`:416`) | how often, and how many times, the watch looks for the entries of a load | ten seconds, then it unregisters itself; the callback answers the interval ``register_timer()`` asked for (`kernwin.hpp:5583-5584`), so both ends of the timer say the same number | `test_ui.py` `test_the_watch_gives_up_after_its_looks`, `test_the_watch_asks_to_be_woken_once_a_second` (round 195: no sentence had this number); round 225: the *count* was the number with no test -- the older test passed `looks=2` and said nothing about the default -- and `test_the_watch_looks_ten_times_and_then_stops` now says the ninth look still asks and the tenth does not |
| `0`-`3` | `ida_compat.MEMBER_DWORD`, `.MEMBER_PTR`, `.MEMBER_PTR_FULL`, `.MEMBER_STRLIT` (`:118-126`) | not a bound: the four kinds a member description can carry -- a dword, a pointer to a type still to come, a pointer to a known type, a string literal | `compute_layout()` and `apply_member_types()` switch on them; a fifth kind nobody taught them would render as a dword, so the four are named here rather than left to `grep` | `test_ida_compat.py` (both fixes-up), `test_ida_9_5_api.py:43-45` |
| the `CHD_*` and `BCD_*` bits | `msvc_rtti.py:39-55` | not bounds: the attribute bits of MSVC's ``rtti.h`` -- `RTTIClassHierarchyDescriptor::attribute` and `RTTIBaseClassDescriptor::attributes` -- quoted with their meanings in the comments above them | a bit read the wrong way would call a base class private that is public; the values are read from the header and never chosen here, which is why `TestTheNamedNumbers` leaves the two families out of its walk | `test_facts.py:76` (`BCD_HASPCHD`), `test_report.py:190` (`CHD_FLAGS`) |
| `0x10000` | `pci_utils.SCAN_BLOCK` (`pci_utils.py:23`) | the bytes one `ida_bytes.get_bytes` hands the scan of a section: 64 KB, which is 8,192 pointer slots on x64 | nothing is skipped -- the bound is on how the section is *read*, not on what is looked at: a block the database will not hand back whole is read one slot at a time, the way every slot was read before round 232 | `test_rtti.py` `test_the_scan_asks_the_database_for_blocks_not_slots` counts the block reads against the slots; round 232 holds every block *size* too: `test_a_block_of_one_slot_finds_the_same_vftables` and `test_an_odd_block_size_finds_the_same_vftables` find the same vftables a block at a time, a slot at a time, and in odd-sized blocks |
The literals that stay literals are the ones that are *facts* of the format, not
bounds: `".text"`, `".data"`, `".rdata"` (the PE segment names, `pci_utils.py`
`segment_view`), `"??_7"` (the vftable symbol, `msvc_rtti.VFTABLE_SYMBOL`),
`"??_R0"`/`"??_R1"`/`"??_R2"`/`"??_R3"`/`"??_R4"` (the RTTI symbols), the
`"??0"`/`"??1"`/`"??_G"`/`"??_E"`/`"??_D"` prefixes the port reads a
constructor/destructor from (`pci_port.py:487`), and `"Functions"` -- IDA's own
window title, which `get_func_colors.get_chooser_data()` defaults to and the dock
call in `pyclassinformer.py:165` names.

Round 196 finished the class the table could not see.  Round 195 gave a
*module-level* number a sentence (its walk, `TestTheNamedNumbers`, holds every
one of them to this file), and round 192 read the literals written inside a
function -- but a number a **comparison** holds something to was read by
neither: `len(signature) > 3`, `msize == 4`, `off_size == 8`,
`seg0.bitness == 2` and seven more.  The `literals` walk reports them now, keyed
by the comparison's own text, and each has its sentence in §9.4.  None of the
eleven was wrong: eight are widths and bitness values read off the headers
(the SDK's ``is_64bit`` is literally ``bitness_ == 2``, segment.hpp:232), two are the
shortest name a mangled string or a signature can still say something with, and
one is a version's two parts.  What was missing was not an answer but the
question -- and the price of a class no walk asks about is that the next one is
written without anyone noticing.

Round 192 walked every integer literal of the package that is not `0`, `1`, `2`
or `-1` -- 111 of them, in nine files -- and read each: the ones above are the
eight that had no account before (the widths of the result list's columns are
the rest, and they are the chooser's layout, not a fact about anything).  Three
of the eight are facts of the format that stay literals on purpose, two are
presentation, and three are policies of the two reports.

A third kind is a *copy of a name*: `DEFAULT_GEN_COLOR` and
`DEFAULT_LIB_COLOR` (`get_func_colors.py:11-12`) are written a second time, as
decimal literals, in five default arguments of four other modules
(`mc_tree.py:224`, `:562`, `method_classifier.py:361`, `pci_chooser.py:253`,
`:429`).  The copies agree, and they are the light-theme values on purpose: a
signature cannot ask the session whether the theme is dark, so the per-session
choice belongs to `default_colors()` alone, and the plugin's own callers pass
what it answered (`pyclassinformer.py:135-142`).  The modules do not import each
other for two numbers -- the load order IDA's `require()` chain gives them is not
worth that -- so `tests/test_colors.py` holds the five equal to the names
instead, and holds that the dark colour is not a default anywhere (round 190).

Round 197 found the same number copied into *prose*: `pci_port.py:44` and
`pci_report.py:55` both say "the 8192-slot limit", and 8192 is the default of the
first row above.  Nothing compared the sentence with the default, so a round that
changed `max_entries` would leave two documents naming a limit the walk no longer
has -- the shape of round 196's `False` fallback, one layer out.
`tests/test_hygiene.TestTheNumberInTheSentence` reads the default out of the
syntax tree and every "the N-slot limit" out of those two files, and a `4096` in
either sentence fails it.  The three 8192s stay three, which is what this table
has said since round 192: they are three limits (the slots of a vtable, the bytes
of a name, and the bytes of a name again for its length), and one name for them
would say the last two are the first.

Round 199 compared the table's first column with the code, which nothing had
done: `TestTheNamedNumbers` (round 195) holds each constant's *name* to this
file, and its value was a hand copy.  Fourteen rows are compared as sets now --
including `0`-`3` against the four `MEMBER_*` kinds and `1000`, `10` against the
two timer constants -- and the seven that are not are literals inside a function
(the stride's `4`, the `78`-column rule, the `0xffffff` packing, `920`,
`to_signed32()`'s pair, the `CHD_*`/`BCD_*` families), which is what the rows say
they are.  The citation in each row is read too: `:84` next to
`mc_tree.MAX_FOLDER_NAME` must be the line that has the name in it.

Round 218 read the column the table had left as prose: the **test** each row
offers as its proof.  Every row names one -- `test_ui.py`
`test_a_long_name_is_shortened_but_stays_unique`, `test_rtti.py:531`,
`test_qtutils.py:289-301` -- and nothing answered whether it is still there.
`tests/test_hygiene.py` `TestTheTestsSectionFiveNames` asks four questions of
each cell now: the file exists, the function and the class it names are defined
in it, a `file:line` citation is inside the file, and a cited line holds code
rather than a blank line or a comment.  All 24 rows pass; three doctored copies
of the table (a test name with a word changed, a file that does not exist, a
line past the end) must be refused, so the gate is known to see a row that lies.

Round 225 asked the last question the table can be asked: when the number moves,
does the test the row names *notice*?  `tools/bounds_check.py` holds a mutation
for each of the 24 rows -- one literal edited at one line, then the row's own
test modules run against a throwaway copy of the tree -- and compares what
happened with what the row claims.  Twenty-two rows must go red; the two that
say in so many words that nothing depends on them (the column widths, the
`78`-column rule) must stay green, which is a claim too, and both did.  The
first run found three things this table had wrong: the alignment mask's test
wrote a locator pointer whose low bits were `10`, which `& 3` and `& 7` both
refuse, so the mask could have been the wrong one and the test would have gone
on passing, and `test_the_alignment_mask_is_the_two_low_bits` now holds both
directions; `WATCH_LOOKS`' test passed `looks=2` and never said what the default
was, so the count could have been 9, and
`test_the_watch_looks_ten_times_and_then_stops` now says nine looks ask for a
tenth and the tenth does not; and the COL `offset` fallback was cited one line
high, at the comment above it.  The tool's `check` half -- every site line still
holding its literal, every test module existing, every case naming a row that is
still here, no row left unmoved -- is what the suite runs.  `run` is the
mutation, and its answer was 24 of 24 agreeing with the row.

Round 226 moved the other half of each bound: the comparison itself.  A number
can be exactly right and its edge wrong by one -- a scan that reads the byte past
the limit, a hierarchy that refuses the largest count it allows, a method of
three classes that says "and 1 more".  `bounds_check.py edges` is the same table
thirteen times over, with `<` moved to `<=` and `>` to `>=` where the number was
moved.  **Nine were already held** at the edge by a test that drives the value
itself: the two slot comparisons of the vftable walk, the two length comparisons
of the string read, the hundredth parent the widget walk may take, the fifth
warning in both modules that count them, IDA 9.2 exactly, and a background of
exactly `0x808080`.  Three were not -- the byte-wise scan's `length < max_len`,
the hierarchy's `<= MAX_BASE_CLASSES`, and the comment's `> MAX_ROLES` -- and each
has a test now: `test_the_byte_wise_scan_reads_no_byte_past_the_cap` counts the
reads, because the *answer* is "too long" either way and only the work differs;
`test_the_count_at_the_bound_is_accepted` drives exactly `0x4000`;
`test_exactly_the_limit_is_listed_in_full` names three classes.  The thirteenth
is **provably the same mutation**: `len(name) >= MAX_FOLDER_NAME` cuts a 240
character name to itself, `name != wanted` stays false, and no digest is
appended.  That one is not a gap, and the table has a verdict for it (`same`,
with the proof) rather than a red row nobody can fix.

Round 227 asked the number table a question about itself: seven of the 24 rows
name more than one site, and a case that moves them together cannot say *which*
one the test saw -- the first site to break the test hides the rest.
`bounds_check.py sites` moves each of those eighteen edits alone.  **Sixteen were
seen**; two were not, and both for the same reason: a test that computed with the
constant instead of naming it.  The classifier's own `MAX_WARNINGS` was never
compared with a number -- `test_ui`'s test said "the count is `mc.MAX_WARNINGS`"
and "`total - mc.MAX_WARNINGS` more", so moving the 5 moved the test with it --
and `RTTIBaseClassArray.size` (`4 * nb_classes`) reached `apply_struct()` and the
re-apply map, but no test compared that map with a number, so a structure twice
as long could be applied to the database in silence.  Both have a test now
(`5`, `8` and "and 3 more" written out; `4 * nb_classes` against the map
`collect_struct_eas()` builds), and the eighteen are all seen.  The third finding
of the round was a test that was worth writing anyway: the second copy of the
widget limit, `get_qmain_window()`'s, was held only at depth two, and a chain of
fifty now drives it at fifty.

Round 228 asked the two tables -- this one and §9.4 -- whether they cover the
*tree* at all.  Both were written by hand, and nothing had ever taken the
integers out of the code and asked where each one is accounted for: a literal
could be added and no table hear about it.  `tools/census.py` walks the package
and gives every integer literal other than 0 and 1 a *role* read off its syntax
-- an index, a bit shift, a mask, a column width, a named flag, a `getattr()`
fallback, the indent of a written file, the radix of a text field -- and a role
that *decides* something (a default argument, a comparison, a call, arithmetic,
an assignment, a return) must be cited by §5 or §9.4.  **133 literals in 34
values, and every one has a verdict.**  The walk found three things:

* the pointer width was written at three places -- twice in `create_struct()` and
  twice in `pci_utils.utils.__init__` -- so a database whose pointers changed
  size would have found one of them unchanged.  `ida_compat.ptr_size()` is the
  one place now, over two names, `PTR_SIZE_32` and `PTR_SIZE_64` (four bytes and
  eight), and `pci_utils.utils` reads it;
* the two default colours were written five times, as the default arguments of
  `mc_tree.show_mc_tree_t()`, `mc_tree.mc_tree_t.__init__()`,
  `pci_chooser.show_pci_chooser_t()`, `pci_chooser.pci_chooser_t.__init__()` and
  `method_classifier.method_classifier()`.  They name
  `get_func_colors.DEFAULT_LIB_COLOR`/`DEFAULT_GEN_COLOR` now, so a colour is
  changed in one place -- and the census is the rule that a sixth copy cannot
  come back, because an un-cited literal is a complaint;
* and the census caught its own round: making the pointer width one call moved
  §9.4's `msize == 4` line from 1042 to 1058, and the walk said so before a
  citation went stale.

Of the 132, **95 are structural** (36 column widths, 24 named flags, 10 indices,
7 masks, 6 values in a table of the model, 4 `getattr()` fallbacks, 4 indents, 2
bit shifts, 1 radix, 1 version tuple) and **37 decide** something: 15 pieces of
arithmetic, 11 comparisons, 7 defaults, 2 call arguments, 1 assignment and 1
other, each cited by §5, by §9.4 or by one of the eight notes the tool holds.

## 6. Doubtful, and what would settle it

These are the places where the plugin does something defensible that no test can
prove, because the other side of the call is IDA:

| Doubt | What the code does | What settles it |
| --- | --- | --- |
| `ida_typeinf.apply_tinfo(TINFO_DEFINITE)` refusing a type | the plugin passes the flag and reports a `False` as "not applied" | real IDA, row 9.39 |
| `get_chooser_rows(GCRF_ALL)` on 9.3 (the comment at `get_func_colors.py:55-57` says "may crash") | the call is guarded and its answer is used only when the kernel gives rows | real IDA, row 9.37, on 9.3 and on 9.5 |
| the dock-position workaround (`pyclassinformer.py:148-153`) | a second `set_dock_pos()` after the first, because the first sometimes lands wrong | real IDA, row 9.68 |
| `"IDA 9.5 ships Qt 6.12"` | the claim was removed from the comment: the SDK does not say which Qt, and the plugin does not depend on it | nothing -- the sentence is gone |
| "may be this is a bug on IDA" (`msvc_rtti.py:2205`, `:2236`) -- IDA accepts a structure type and does not apply it | the parse waits for the analysis, applies the structs again, waits again, and reports nothing | real IDA, row 9.89: a run after the types were deleted is where the second pass shows |
| the class a method is filed under (`method_classifier.py:474`, `:364`, `:386`) | the class is the one the vftable's locator names -- `class_name = col.name` at `:474`, not the folder the file sits in (round 233: a name read from a path entry can belong to a base subobject) -- and a function that writes several vftables is named after the most derived of them (`:364`), a base of it being a *class* rather than a short name (round 240: the entry `class_bases()` keeps is the base's whole name, so two instances are two chains and a function that writes both is not one class's).  The name the prefix is written from is `class_prefix()` at `:386`: the short name (`Box<int>` becomes `Box`) while one class carries it, and the whole name when two classes of the database share the short one, because then it is not one class's (round 236 -- the folder was always the whole name, so the database held the same class under two).  One name per class: the candidates that cannot take it are counted and said once (round 234).  A name the parser cannot read keeps its name, and `name_kind()` decides whether a name is IDA's at all, and the prefix beside it is the fallback for a database that cannot answer (`:275`; round 266 made that guess one list, `ida_compat.AUTO_NAME_PREFIXES`, shared with the port).  No "longest prefix" is chosen anywhere: this row said one was chosen until round 209, and the census of the package finds no such code | real IDA, row 9.90: whether the class a function landed in, on a real database, is the right one -- a binary where the symbols of two classes share a prefix is the case that shows it |
| the characters in the name of a template instance | `class_prefix()` writes the whole class name when two classes of the database share the short one (`method_classifier.py:386`, round 236), so a name can hold `<`, `>` and the `::` of a nested template argument; the model accepts them (`tests/mock_ida/ida_name.py`), `rename_func()` writes with `SN_NOWARN` -- not `SN_NOCHECK` -- reads the name back expecting it unchanged, and counts a refusal as `name_refused` | real IDA, row 9.93: what `ida_name.is_ident()` and `set_name()` answer for `Box<int>::possible_ctor_or_dtor`, and for a nested `Box<std::pair<int, int> >`, in a database whose `ida.cfg` is the user's.  The port tool asks the same question of the same function before it writes a composed name (`name_ida_can_keep()`, round 238), so one answer settles both |
| `get_chooser_rows()`'s second parameter (`get_func_colors.py:38`, `:50`, `:59`) | the **caption** `"Functions"` is passed, and both SDK entry points take a caption -- `get_chooser_rows(out, const char *chooser_caption, what)` (`kernwin.hpp:7462`) and `get_chooser_obj(const char *chooser_caption)` (`:7438`); no line of the package calls `get_chooser_obj()` at all, so the object form this row described for twenty rounds was never the code (round 209, `test_colors.py`) | real IDA, row 9.92: whether the caption form answers rows on a live 9.5, and what `GCRF_ALL` does there |
| a complete object locator whose fields cannot be read (`msvc_rtti.py:1743-1751`) | every field is defaulted before the read and the `tdea` check after it refuses `BADADDR`, so a half-read locator is not reported; `test_rtti` now makes the read raise, and the class is gone from the report with nothing printed (round 184 -- the handler used to be the one no test entered) | real IDA, row 9.91: whether a live IDA hands back a half-read locator, and what its six dwords are |

Everything in this table is also on the list of questions in §7 of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md); this file only says
which of them are still open after round 209.

Round 209 re-asked every row of this table of the code, which nothing had done
since the rows were written: **two of them described code that was not there**.
The chooser argument was said to be the object `get_chooser_obj()` answered, and
the function only ever passes the caption -- which is what the SDK takes -- and
calls `get_chooser_obj()` nowhere; and a class was said to be guessed from the
longest matching prefix, and no such guess exists: the class comes from the
parse.  Both rows are open *questions about a live IDA* and stay, with what they
say corrected and with a test behind each (`test_colors.py` holds the caption
and the absence of the object form; `test_docs` counts the rows).


## 7. What this did to the numbers

| Figure | Round 163 | Round 164 | Round 165 | Round 166 | Round 167 | Round 168 | Round 169 | Round 170 | Round 171 | Round 172 | Round 173 | Round 174 | Round 175 | Round 176 | Round 177 | Round 178 | Round 179 | Round 180 | Round 181 | Round 182 | Round 183 | Round 184 | Round 185 | Round 186 | Round 187 | Round 188 | Round 189 | Round 190 | Round 191 | Round 192 | Round 193 | Round 194 | Round 195 | Round 196 | Round 197 | Round 198 | Round 199 | Round 200 | Round 201 | Round 202 | Round 203 | Round 204 | Round 205 | Round 206 | Round 207 | Round 208 | Round 209 | Round 210 | Round 211 | Round 212 | Round 213 | Round 214 | Round 215 | Round 216 | Round 217 | Round 218 | Round 219 | Round 220 | Round 221 | Round 222 | Round 223 | Round 224 | Round 225 | Round 226 | Round 227 | Round 228 | Round 229 | Round 230 | Round 231 | Round 232 | Round 233 | Round 234 | Round 235 | Round 236 | Round 237 | Round 238 | Round 239 | Round 240 | Round 241 | Round 242 | Round 243 | Round 244 | Round 245 | Round 246 | Round 247 | Round 248 | Round 249 | Round 250 | Round 251 | Round 252 | Round 253 | Round 254 | Round 255 | Round 256 | Round 257 | Round 258 | Round 259 | Round 260 | Round 261 | Round 262 | Round 263 | Round 264 | Round 265 | Round 266 | Round 267 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tests | 1560 | 1565 | 1572 | 1606 | 1610 | 1621 | 1626 | 1629 | 1634 | 1637 | 1641 | 1643 | 1646 | 1650 | 1658 | 1667 | 1679 | 1687 | 1692 | 1697 | 1709 | 1711 | 1714 | 1723 | 1731 | 1750 | 1771 | 1791 | 1820 | 1825 | 1836 | 1838 | 1845 | 1850 | 1861 | 1873 | 1880 | 1886 | 1891 | 1894 | 1901 | 1904 | 1907 | 1920 | 1932 | 1935 | 1940 | 1947 | 1956 | 1960 | 1966 | 1972 | 1996 | 2004 | 2008 | 2014 | 2035 | 2070 | 2081 | 2086 | 2094 | 2099 | 2105 | 2110 | 2113 | 2139 | 2143 | 2150 | 2159 | 2166 | 2178 | 2182 | 2193 | 2207 | 2211 | 2218 | 2224 | 2225 | 2229 | 2236 | 2240 | 2243 | 2248 | 2251 | 2252 | 2268 | 2274 | 2278 | 2285 | 2295 | 2307 | 2315 | 2327 | 2341 | 2357 | 2368 | 2380 | 2389 | 2399 | 2405 | 2406 | 2407 | 2428 | 2442 | 2447 |
| statements / missed | 5806 / 181 | 5806 / 181 | 5813 / 169 | 5813 / 169 | 5813 / 169 | 5813 / 169 | 5813 / 169 | 5810 / 153 | 5810 / 153 | 5810 / 153 | 5810 / 153 | 5810 / 153 | 5810 / 153 | 5810 / 153 | 5810 / 153 | 5810 / 153 | 5812 / 153 | 5814 / 148 | 5814 / 148 | 5814 / 148 | 5823 / 148 | 5823 / 146 | 5823 / 146 | 5823 / 146 | 5823 / 146 | 5823 / 146 | 5823 / 146 | 5823 / 146 | 5819 / 109 | 5819 / 109 | 5811 / 100 | 5804 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5803 / 99 | 5787 / 87 | 5787 / 87 | 5787 / 87 | 5787 / 87 | 5787 / 87 | 5787 / 87 | 5787 / 87 | 5787 / 69 | 5787 / 69 | 5787 / 69 | 5787 / 69 | 5787 / 60 | 5787 / 26 | 5783 / 11 | 5781 / 4 | 5781 / 4 | 5781 / 0 | 5781 / 0 | 5781 / 0 | 5781 / 0 | 5788 / 0 | 5788 / 0 | 5788 / 0 | 5788 / 0 | 5816 / 0 | 5853 / 0 | 5860 / 0 | 5860 / 0 | 5884 / 0 | 5882 / 0 | 5934 / 0 | 5945 / 0 | 5945 / 0 | 5965 / 0 | 6005 / 0 | 6017 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6032 / 0 | 6035 / 0 | 6036 / 0 |
| branches / partial | 2338 / 175 | 2338 / 175 | 2340 / 174 | 2340 / 174 | 2340 / 174 | 2340 / 174 | 2340 / 174 | 2340 / 174 | 2340 / 173 | 2340 / 173 | 2340 / 173 | 2340 / 173 | 2340 / 173 | 2340 / 173 | 2340 / 173 | 2340 / 173 | 2340 / 173 | 2340 / 168 | 2340 / 168 | 2340 / 168 | 2344 / 168 | 2344 / 168 | 2344 / 168 | 2344 / 168 | 2344 / 168 | 2344 / 168 | 2344 / 168 | 2344 / 168 | 2342 / 156 | 2342 / 156 | 2334 / 145 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 142 | 2328 / 141 | 2328 / 141 | 2328 / 141 | 2328 / 141 | 2328 / 141 | 2328 / 141 | 2328 / 141 | 2328 / 120 | 2328 / 120 | 2328 / 120 | 2328 / 120 | 2328 / 111 | 2328 / 77 | 2324 / 62 | 2322 / 55 | 2322 / 55 | 2322 / 53 | 2322 / 51 | 2322 / 51 | 2322 / 51 | 2322 / 51 | 2322 / 51 | 2322 / 51 | 2322 / 51 | 2330 / 52 | 2348 / 51 | 2352 / 51 | 2352 / 51 | 2360 / 51 | 2360 / 51 | 2386 / 51 | 2392 / 51 | 2392 / 51 | 2404 / 51 | 2430 / 51 | 2440 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 51 | 2446 / 34 | 2446 / 34 | 2448 / 31 |
| coverage | 95% | 95% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 96% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 97% | 98% | 98% | 98% | 98% | 98% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% | 99% |
| `except` handlers never entered (of them silent) | 21 (15) | 21 (15) | 15 (9) | 15 (9) | 15 (9) | 15 (9) | 10 (4) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 7 (1) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 6 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| silent handlers on the list | 92 | 92 | 98 | 98 | 98 | 98 | 98 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 97 | 98 | 98 | 99 | 99 | 99 | 100 | 100 | 100 | 100 |
| findings of the walks (of them accounted for) | -- | -- | -- | 56 (56) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 108 (108) | 113 (113) | 113 (113) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 124 (124) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) | 125 (125) |
| citations into the SDK, resolved | 1254 | 1257 | 1257 | 1283 | 1318 | 1318 | 1318 | 1318 | 1318 | 1318 | 1318 | 1318 | 1324 | 1324 | 1324 | 1324 | 1328 | 1328 | 1328 | 1328 | 1328 | 1328 | 1328 | 1328 | 1328 | 1330 | 1335 | 1335 | 1335 | 1340 (267 into code) | 1361 (288 into code) | 1364 (289 into code) | 1374 (289 into code) | 1380 (289 into code) | 1380 (289 into code) | 1380 (289 into code) | 1380 (289 into code) | 1380 (289 into code) | 1380 (289 into code) | 1380 (289 into code) | 1381 (289 into code) | 1381 (289 into code) | 1381 (289 into code) | 1382 (289 into code) | 1396 (300 into code) | 1400 (300 into code) | 1411 (300 into code) | 1416 (991 name a symbol, 300 into code) | 1416 (991 name a symbol, 300 into code) | 1426 (994 name a symbol, 307 into code) | 1426 (994 name a symbol, 307 into code) | 1426 (994 name a symbol, 307 into code) | 1443 (1001 name a symbol, 317 into code) | 1451 (1007 name a symbol, 319 into code) | 1457 (1013 name a symbol, 319 into code) | 1463 (1019 name a symbol, 319 into code) | 1465 (1021 name a symbol, 319 into code) | 1465 (1021 name a symbol, 319 into code) | 1465 (1021 name a symbol, 319 into code) | 1465 (1021 name a symbol, 319 into code) | 1472 (1023 name a symbol, 324 into code) | 1472 (1023 name a symbol, 324 into code) | 1472 (1023 name a symbol, 324 into code) | 1472 (1023 name a symbol, 324 into code) | 1472 (1023 name a symbol, 324 into code) | 1472 (1023 name a symbol, 324 into code) | 1472 (1023 name a symbol, 324 into code) | 1476 (1023 name a symbol, 328 into code) | 1477 (1023 name a symbol, 329 into code) | 1479 (1024 name a symbol, 330 into code) | 1479 (1024 name a symbol, 330 into code) | 1487 (1031 name a symbol, 331 into code) | 1493 (1037 name a symbol, 331 into code) | 1493 (1037 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1495 (1039 name a symbol, 331 into code) | 1498 (1039 a symbol, 334 into code) | 1500 (1041 a symbol, 334 into code) | 1545 (1044 a symbol, 376 into code) | 1578 (1059 a symbol, 394 into code) | 1581 (1060 a symbol, 396 into code) | 1581 (1060 a symbol, 396 into code) | 1581 (1060 a symbol, 396 into code) | 1581 (1060 a symbol, 396 into code) | 1581 (1060 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1582 (1061 a symbol, 396 into code) | 1652 (1061 a symbol, 466 into code) | 1659 (1066 a symbol, 468 into code) | 1653 (1066 a symbol, 462 into code) |
| uppercase names of the model accounted for | 269 integers | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) | 308 (269 numbers, 39 not) |
| names of the model against the SDK (not in it / unexplained) | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 616 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) | 614 (90 / 0) |
| rows of `docs/real-ida-checks.md` (of them cited) | -- | -- | 137 (23) | 137 (23) | 137 (23) | 138 (27) | 138 (27) | 138 (27) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 139 (28) | 140 (29) | 140 (29) | 140 (29) | 140 (29) | 140 (29) | 140 (31) | 140 (30) | 140 (31) | 140 (30) | 140 (31) | 140 (30) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 140 (31) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) | 141 (32) |
| open doubts with a probe in `tools/ida_probe.py` | -- | -- | -- | -- | -- | -- | -- | -- | 0 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 6 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 | 8 |
| definitions whose body no measured line reaches (of them removed) | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | 0 (1) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |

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
and its `add`, less the two `pass` bodies the warnings replaced.  Round 166's
thirty-four tests are the five walks and the block they write
(`tests/test_inventory_check.py`); the statement and branch totals did not move,
because a parameter that was never read is deleted and not executed -- what
moved is the number the document must account for: 56 findings, and the four
arguments of §3 that the walk found and the round removed.  Round 167's four are
the call-graph walk (`tests/test_inventory_check.py`), which took the findings
from 56 to 108 without a line of the plugin changing: the 52 rows it added were
already there, and the hand list of §4 had nine of them.  The last row's 104, which stood for two
rounds, is not a number either the list or the walk reproduces: the row is the
list now, and the list reads `pyclassinformer_plugin.py` too.  Round 188's nineteen are five in
`tests/test_workflows.py` (the runner's `--shuffle`, the seed it prints, the step
that uses it and the sentence a seed that is not a number gets),
eleven for the three tools that now say which file they wanted instead of
raising `FileNotFoundError` (`tests/test_rows_check.py`,
`tests/test_inventory_check.py`, `tests/test_sentences_tool.py`) and three for
the reset (`tests/test_the_tests.py`); nothing in `pyclassinformer/` changed, so
the statement, branch, handler and finding counts stand still for the first time
in three rounds.  Round 189's twenty-one are six in
`tests/test_ida_probes.py` (the wrapper around every probe, and five rows' probes
under the model: 9.37, 9.39, 9.90, and the two ways 9.92 answers -- the paragraph
said four here, and nineteen in all, until round 252 counted the column), three in
`tests/test_rows_check.py` (the "no §6" and "no probe script" answers, and the
`§6 names no row` rule), three in `tests/test_sentences_tool.py` (the report mode,
`--verbose`, and the gate's exit 1), four in `tests/test_inventory_check.py`
(a default of `None`/`True`, `without_block()` without markers, the `tokenize`
skip, and `main counts --update`), and five in `tests/test_silent_handlers.py`
(the tools' own six silent handlers).  Nothing in `pyclassinformer/` changed, so
the package figures stand still again: what moved is in `tools/`.

Round 194's two are a jump clicked in both windows (one refused address, and the
second window must not say it again) and the identity of the one version rule;
what the round really did was a census of the *code*, not of the coverage: five
functions had an identical body in two modules, and three of them were the same
function twice (§11).  Merging them cost seven statements and six branches, and
took three half-taken branches with it (two of them the `return True` of a
`jump_to()` that the other copy could also take); the eleven tests of round 193 and
the two of this one are the 1838.  The walks grew by five findings for the same
reason a duplicate is a finding: `might`, `i think` and `sometimes` are how five
comments admit that the parser is guessing about the file in front of it, and
they were not words the walk knew.

Round 193's eleven are three in `tests/test_rtti.py` (the two flags no image of
the corpus sets -- `CHD_VIRTINH` and `CHD_AMBIGUOUS` -- and the three together),
three in `tests/test_ida_compat.py` (the menu entry IDA already draws on a
second load, the detach that could not be put back, and the structure a second
parse replaces), five in `tests/test_ui.py` (the row callbacks handed a row and
the selection a list, a multiple-selection chooser refreshed with a list, the
flags that make the tree single-selection, a selected row re-filed under the
folder it moved to, and a row that did not move) and one in
`tests/test_ida_9_5_api.py` (`get_udt_details()` answering `False` after
`find_udm()` named the index); one test of `tests/test_ui.py` was removed, the
old claim that a callback handed a list reads its first row, so twelve added and
one removed are the column's eleven.  Seven statements stopped
being missed; eight were deleted with the four dead unwraps (§10) -- two in
`mc_tree_t.OnGetLineAttr`, six in the three row callbacks of the result list --
and eleven half-taken branches stopped being half-taken and none appeared.

Round 195's seven are the walks' own answer to "what is left": one in
`tests/test_ida_compat.py` (a save of the member types that is refused, which
the function used to call a success), three in `tests/test_hygiene.py` (the
named numbers: the walk finds them, a flag and a colour stay out of it, and
every name it finds is in §5), one in `tests/test_rtti.py` (every structure that
inherits `RTTIStruc` fills in `get_members()`, so the base's `NotImplementedError`
cannot be reached by a sixth), one in `tests/test_ui.py` (the watch registers
with `WATCH_INTERVAL_MS` and answers it back) and one in `tests/test_utils.py`
(the tree's separator is `/` whatever the host calls one).  The changes to
`tests/test_ida_probes.py` are not new tests but the end of a leak: row 9.37's
window stayed in the model's `CHOSERS`, so a shuffle that drew row 9.92 after it
read the wrong window (seed 11); `the_functions_window()` parks the registry for
the length of a test.  One statement
stopped existing -- `return True` became `return _save_tinfo(...)`, the whole
point of the round -- and the missed count did not move, because the line that
replaces it is on a path the tests already walked: 5804/99 became 5803/99.  The
citations grew by ten as §5 learned the numbers that had no sentence.

Round 196 changed no test of the parser or the UI: its five are
`tests/test_hygiene.py` `TestTheOptionFallbacks` (the walk of the fallbacks, one
that disagrees, one that is not a fallback, and the rule itself) and
`tests/test_port.py` `test_the_tool_name_the_reader_wants_is_the_one_the_writer_writes`
-- the name `pci_report` writes and `pci_port` refuses anything but, which the
conversion tests held only as "the report was refused".  What moved is
the walks: `literals` went from 8 to 19, because the walk now reads the integer a
comparison holds something to as well as the integer a default argument
carries -- eleven new sentences in §9.4, no finding that was wrong, and one class
of line that no gate asked about before.  `docs/ida-9.5-api-check.md` grew by one
item and item 102's table and §9's counts were rewritten by
`inventory_check.py counts --update`; the citations grew by six as the new
sentences learned the header lines they name.

Round 197 changed no statement of the package: it changed what the *documents*
are held to.  §10 of this file was a table a person measured in round 193, and
by round 196 it said 145 half-taken branches where the run printed 142, with
three rows wrong in both columns; nothing compared it, so nothing said so.  The
table is written by `inventory_check.py branches --update --coverage <json>` now
-- one row per module, three columns (the lines no run executes, the branches
half-taken, and the arcs landing on a line no run executes) -- and this tree's
run is 99 / 142 / 83.  The 83 were read one by one: every one is an early
`return` for a call that refused, a `counters = {}` after the report path
raised, a `pass` after a damaged structure, the `__main__` guard, or the
`ImportError` shim, which is the two kinds §10 already argues.  The second
change is a number in prose: two files say "the 8192-slot limit" and nothing
compared the sentence with the default it describes, so
`TestTheNumberInTheSentence` does.  Eleven tests are new (eight of the command,
one that §10's rows are the package's modules, two of the sentence), which is
1850 became 1861, and the walks, the citations and the counts are where round
196 left them.

Round 198 asked the same question of the *numbers in prose*, and three of them
were wrong rather than merely ungated.  Items 151 and 152 each said six and then
listed seven (9.37, 9.39, 9.68 and 9.89-9.92), where §6 has had seven since
round 189; item 136 counted the probe script's probes twice in one sentence --
six, and then seven -- for a script that has one probe per row §6 names; and
item 103's present-tense "the whole tree is 108 findings, 108 answered" had been
describing a tree the walks left sixteen findings ago.  All three are rewritten, and the rule is
`tests/test_docs.TestTheCountsWrittenInWords`: it reads a count spelled in words
("fifty-two", "sixteen", "seven") and compares it with what answers it -- the
reach walk, its six-part breakdown against the categories §9.6's reasons fall
into, item 103's table of the same numbers, item 66's numbered features, §11's
three duplicates and their files, the README's copies, and
`docs/real-ida-checks.md`'s six against §6's seven.  Twelve tests are new, which
is 1861 became 1873, and no statement of the package changed, so §10's table and
§7's coverage line are round 197's run.

Round 199 found the last place a number is written twice with nothing comparing
the two: §5's own table.  Its first column is a hand copy of seventeen numbers,
and round 195's rule only asks whether the *name* is in the document.  Fourteen
of the rows are compared with the code now -- as sets, so `0`-`3` is the four
`MEMBER_*` kinds and `1000`, `10` are the two timer constants -- and each row's
``(`:84`)`` is held to the line that has the name in it.  The other
citations into this repository (296 of them in four documents) are held inside
their files, which the header citations have had since round 66 and these had
never.  Seven tests are new, which is 1873 became 1880; the walks, the counts
and the coverage are round 197's run, because no statement of the package
changed.

Round 200 found the one place where a whole *document* is a copy of what the
code writes: the two JSON samples in the README.  A test holds both to their
writers now -- the report's top-level and per-vftable keys against
`build_json()` and its timestamp parsed with the export's own format string, the
port file's top, row and method keys against `pci_port.collect()` -- and the
smallest defect it found was the report sample's ``generated`` missing the ``Z``
the writer stamps.  The second answer was a sentence about a paste: row 9.77 of
`docs/real-ida-checks.md` says the load prints four to eight lines, and a test
reads that band and counts the lines (seven).  Six tests are new, which is 1880
became 1886; item 66's row for `tests/test_port.py` moved to 283 because that
test counts its own module.

Round 201 asked the same question of the tools, and their docstrings were the
last copy nothing read.  The count of walks was stale in three places at once --
`tools/inventory_check.py` opened with "The four walks" while it runs six, §9's
heading said "The four walks, as a table" over six subsections, and the
sentence under its block called the coverage commands "the two walks this file
is made of" -- and `tools/ida_probe.py` said §6 "names the six of them" for the
seven rows it probes.  Each of those numbers is one the code counts, so
`tests/test_docs.TestTheCountsTheToolsState` reads the word out of the tool's
first line, out of §9's heading, out of the README and out of this API document
and compares it with `len(inventory_check.KINDS)`, and the probe script's word
with the rows `tools/rows_check.py` finds.  The second answer was a menu label:
three tests in `test_qtutils` quoted `... report as text.`, one period where
`pci_chooser.EXPORT_ACTIONS` writes an ellipsis, so every constant in `tests/`
starting with the prefix those three labels share is now held to the registered
labels, the `{}` template or a truncation with `...`
(`tests/test_ui.TestEveryExportLabelATestQuotes`), and row 9.78 spells the three
labels out.  Five tests are new, which is 1886 became 1891; the walks, the
coverage and every count in §7 are round 200's, because no statement of the
package changed.

Round 202 asked the question of the numbers the documents state about *data*
rather than about code, and found two that had stopped being recounted.  Item
118 of the API document said `pyclassinformer/lib_classes.json` "ships 486
exact class names" and deleted one of the 486 in the same paragraph, so the
page was one ahead of the file from the round that wrote it, and this file kept
the sentence in the present tense about a rule that is gone; the file ships 485,
and a test reads the digits out of item 118 and compares them with the list.
The other was `pci_config.saved()`'s docstring: "the same thirteen boxes" where
`OPTIONS` holds fourteen -- both true, because the fourteenth is the other
radio of the search area -- and the sentence now says which of the two it
counts, held by a test to `OPTIONS` less the radio.  What was missing rather
than wrong was a check: the README's options table states each default in its
third column, and the test that read the table took only the names and the row
count, so all fourteen defaults could have drifted from `pci_config`'s class
attributes in silence; they agree today, and a test now says so.  And a gate
had stopped looking: item 66's rule holds every `module (N)` in the feature
table to the module's count, and its pattern wanted the parenthesis right after
the digits, so the first row -- which writes the count, a colon and the list of
what it counts -- had never been read and said 11 where `test_utils.TestOptions`
had 15.  That group is optional now, the row says 15, and the mutation the rule
was written for fails it again.  Three tests are new, which is 1891 became 1894;
the walks, the coverage, the rows and the citations are round 201's run,
because no statement of the package changed.

Round 203 asked the question the other way round: what the SDK's own
documentation says, that this repository does not use.  The answer was a rule
the documents have stated since round 98 -- "an answer nothing reads is an
answer that cannot be checked" -- that nothing counted.  `tools/sdk_check.py`
has a tenth check now, `answers`: every `ida_x.name(...)` call of a function
whose header documents what it returns, written as the whole of an expression
statement, is a call whose answer is thrown away, and each one must be on the
`UNREAD` list with its reason.  It found **31 dropped answers over 7 calls**,
all seven already decided by the document or by a comment: `add_func()` twice
(the effect is the answer -- both callers ask `get_func_start()`), the toolbar
pair (cosmetic, item 47), the teardown's `unregister_action()`,
`detach_action_from_menu()` and `unregister_timer()`, and `msg()`, whose
header documents the number of bytes it wrote.  The list is checked both ways,
so a discard added tomorrow fails the run and an entry whose call starts
reading its answer fails too.  Seven tests are new, which is 1894 became 1901;
the statements, the branches and the walks are round 202's, because only the
tools and the documents changed.

Round 204 turned round 203's rule on the other half of the call graph.  The
`answers` check read IDA's documented returns; the calls into this package --
`pci_report.export()`, `ida_compat.apply_struct()`, `pci_config.save()` and the
rest -- answer too, and nothing looked at them.  There is no header to quote,
so the walk asks the module's own source whether the function returns a value at
all (`return None` is not one), and it found **17 dropped answers over 9
functions**, every one of them a decision that was already written in the code
or in a docstring, and none of them on a list until now: `apply_struct()` (the
answers are kept in `_UNTYPED` for `run()`'s one line), `apply_member_types()`
(cosmetic by its docstring), `ensure_dir()`, `show_pci_chooser_t()` (the window
keeps the reference), `pci_config.save()` and `remember_export()` (each prints
its own warning), `pci_report.export()` and `export_last()` (the sentence is
inside them) and `run_pci()`.  The list is `UNREAD_LOCAL`, with the same
two-way rule as the other one, and the alias it reads comes from the file's own
`import pyclassinformer.x as alias` line -- indented or not, which the first
draft was not, and `method_classifier`'s two imports under `if tree_categorize:`
were invisible to it until the tests asked.  Three tests are new, which is 1901
became 1904; the statements, the branches and the walks are round 203's,
because only the tools and the documents changed.

Round 205 closed the third shape of call.  `answers` read IDA's documented
returns (round 203) and the calls into this package's modules (round 204);
`self.method()` -- a class calling one of its own -- was the last one, and the
one where a failure has the shortest distance to hide.  The walk resolves the
name against the class the call sits in, so `self.Refresh()` (`Choose`'s) and
`self.hook()` (another module's class) are out of it by construction, and it
found **13 dropped answers over 2 methods**: `mc_tree_t.add_item()` (both
answers are read inside -- one line per answer and per database, round 138) and
`pci_plugin_t.make_the_menu()` (the answer is recorded in `_MENU_ANSWER` for
the report and said when the menu is refused).  The list is `UNREAD_METHOD`,
keyed `Class.method`, with the same two-way rule.  Three tests are new, which is
1904 became 1907; the statements, the branches and the walks are round 204's,
because only the tools and the documents changed.

Round 206 turned the walk around.  Every check until it asked what the plugin
asks IDA for; the twelve classes that derive from an IDA class -- `Choose`,
`dirspec_t`, `action_handler_t`, `Form`, `UI_Hooks`, `plugin_t`, `plugmod_t` --
are the other direction, the names IDA calls into, and nothing had ever compared
them.  The members come from the export list, which spells a class's members out
in full, and from the C++ class's header, which has the ones the list does not
(`plugmod_t` has no member there at all, and `plugin_t` has `run` and `term` and
not `init`): **48 of their 80 methods are the base's** and 32 are their own --
28 named somewhere in the package, 2 Python protocol methods, and 2 kept for
backwards compatibility since round 100 (`get_hierarychy()`,
`get_hierarychy_order()`), which are the first two entries of `OWN`.  Fifteen
class attributes, 5 of them fields the kernel reads.  Two rules fail outright
and neither existed: a name that differs from the base's only by case
(`OnGetline` for `OnGetLine` -- every offline test would still pass) and a pure
virtual left unimplemented; the SDK's three C++ bases declare seven, and all
seven are implemented.  Thirteen tests are new, which is 1907 became 1920; the
statements, the branches and the walks are round 205's, because only the tools
and the documents changed.

Round 207 closed the half of the callback a name is not.  Round 206 compared the
twelve classes by name; the shape -- how many arguments IDA hands a method -- was
still nobody's question, and a callback that wants one more raises a ``TypeError``
inside IDA's own loop.  The door was a gap in `signatures`: it read the top-level
functions of ``pywraps/`` and not their classes, so `Choose` and `Form` were
compared with nothing.  Reading the classes took 28 compared callables to 45, and
it found the model *laxer* than IDA in three places -- ``Form.__init__``,
``Form.EnableField`` and ``Form.GetControlValue`` were ``*args``/nothing where the
SDK takes two, two and one, so ``Form()`` and ``EnableField(ctrl)`` passed here and
raise in IDA, and the value of a control was a hard ``0`` for every control -- plus
one parameter name (`SetControlValue`'s ``control`` against the SDK's ``ctrl``).
With the classes read, `overrides` compares the shape of 40 callbacks from three
sources in order (31 a Python stub, 7 the C++ declaration, 2 the SDK's own
examples) and finds **0 differently shaped**; the 8 it does not compare are the
classes' own constructors, which this package calls and the kernel does not.
Twelve tests are new, which is 1920 became 1932; the statements, the branches and
the walks are round 206's, because only the tools, the model and the documents
changed.

Round 208 asked the coverage walk for the six `except` bodies no run had ever
entered.  They had been written down since round 157 as "the import-time shims
that only run on a Python old enough to need them" -- named as unreachable
instead of closed -- and reading them took a line of the answer each.  Four were
the same three lines: `try: ModuleNotFoundError` / `except NameError:
ModuleNotFoundError = ImportError`, in `method_classifier.py`, `pci_config.py`,
`pci_utils.py` and `qtutils.py`.  ``ModuleNotFoundError`` arrived in **Python
3.6**, and this plugin's requirements are "IDA Pro 7.4 or later" and "Python 3.x
(tested on Python 3.8, 3.10, 3.11 and 3.12)" (`README.md`): the ``except`` branch
of those four asks for a Python the plugin cannot run on, so it is dead code,
not a doubt -- and two of the four (`pci_utils.py`, `qtutils.py`) never read the
name they defined.  Deleted, which is what round 169 did to the handler around
`data.decode("utf-8", "replace")`.  The other two were real code the model cannot reach: the entry point's
fallbacks for a 7.4 that has neither `PLUGIN_MULTI` nor `plugmod_t`
(`pyclassinformer_plugin.py:23`, `:29`) -- so a test takes the two names away
from `ida_idaapi`, reloads the plugin file, asserts `PLUGIN_DRAW`, `object` and
`g_plugmod_flag == False`, and reloads it back (a reload is what IDA's own
`require()` does, round 89).  The count of handlers no run enters is **0** now,
and a new rule in `tests/test_hygiene.py` (`python_guesses()`) refuses the shim
if it is ever written again -- with the second test that shows the rule can
still see one.

The four files lost five lines each, so the 24 citations that pointed into them
below the removed block were moved down by five by a script and by hand for the
three bare ``(`:42`)`` forms of §5, where a number belongs to the row's module and
not to the test file beside it; `test_docs` and `test_hygiene` hold every one of
them to the line it names.  A citation into a line that moved is the price of
deleting code from a commented tree, and it is the reason the shift is a script
and the check is a test.

Round 209 did what the previous rounds did to the code, to the four lists the
documents keep: it read each one against what it describes.  **Not
implemented** (§1, 6 rows), **hard-coded** (§5, 24 rows), **doubtful** (§6, 8
rows, 7 open with a probe) and **unknown** (§1 of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md): 207 unresolvable
callables, 90 surface names, 8 constants) were walked one by one, and the walk
found the thing a list nobody re-reads is for: **two of §6's rows described code
that is not in the tree.**  The chooser argument was said to be the object
`get_chooser_obj()` answered, and `get_func_colors.py` passes the caption
`"Functions"` -- which is what the SDK takes (`kernwin.hpp:7462`, `:7438`) --
and calls `get_chooser_obj()` nowhere; a class was said to be guessed from the
longest matching prefix, and no such guess exists: the class comes from the
parse (`method_classifier.py:478`).  Neither row was removed, because the
question each asks of a live IDA is real; what changed is what they say the code
does, and `tests/test_colors.py` now holds the argument to a string and the
absence of the object form.

The other list had the opposite gap: §5 is complete for a default argument and
for a comparison, and a number an *operator* scales by was in neither the walk
nor the table.  `udm.offset // 8` is the type system's bit-to-byte unit
(`typeinf.hpp:5468`), `ver // 100` the two digits of `IDA_SDK_VERSION`
(`pro.h:36`), `"=" * 78` a rule's width, `& 3` the mask an address survives, and
the tree's nine widths are the layout its prose had described and its table had
not cited.  Three rows are new (the `8` of five sites, the `100`/`10`, the
widths) and one row gained two sites; `tests/test_hygiene.py` walks the
arithmetic of the package and fails on a site §5 does not cite, which is the
class of number that had no home.

The fourth list cannot be recounted here -- it is the one the SDK comparison
prints -- so `tests/test_docs.TestTheFourLists` recounts the other three (§1's
6 rows, §5's 24, §6's 8, and the 7 probes) against item **164**'s table, which
is where the four now sit together for a reader who wants the whole question in
one place.  A list is a claim like any other: the rows are the answer, and the
number above them is what a round has to keep true.

Round 256's fourteen tests are thirteen in `tests/test_tables_check.py` (the
five documents of a stand-in tree held against what a table is -- a row that does
not close, a table with no header under it, a row that is not the width of its
header, a `|` written inside a code span without its backslash, a table inside a
fence, and a fence left open -- and then the five documents of this checkout,
which is where the six shapes were found) and one in `tests/test_the_gates.py`
(the gate as a command, with the two numbers of its summary).  Nothing in
`pyclassinformer/` changed, so the statements, branches, coverage, the handlers
and the 125 findings stand still; the citations did not move either, because the
new tool cites no line of the SDK.

Round 257's sixteen tests are thirteen in `tests/test_the_gates.py` and three in
the files whose command was asked, and they are the commands and the refusals no
test had ever reached.  Two commands existed only in their own `--help`:
`census.py walk` prints the census as a table of roles -- every literal with the
role its syntax gives it -- and `inventory_check.py lists` prints the four lists
of what is not known yet as four lines, and neither had been run by the suite or
by CI.  Both are run now, and what they print is read for its shape.

`tools/bounds_check.py` was the least covered file of the tools at **43%**:
`check` says nothing on a good tree, so the sentences it has for a bad one had
never printed.  Each is asked for now with one broken case -- an expectation
that is not a word, a §5 row the document no longer holds, a file that is not
there, a line that is not there, a literal moved to itself, a renamed test
module, a `survives` case whose row does not promise it, a row of five that no
case moves, an edge that is neither killed nor provably the same, an edge that
changes nothing and gives no reason, and a folder that is not the repository
root.  That file's two other commands, `sites` and `edges`, had never been run
either: against this tree `sites` answers **18 sites of 18 multi-site rows,
every one killed by a test**, and `edges` **13 of 13 agree with their row** -- so
a row with two sites is a claim about each of them, and until now nobody had
asked.

The rest are the range a §1 row can cite and the arithmetic a §13 line reads
(`inventory_check`), the third line of `four_lists` when the sentence with the
numbers is gone, and the second row after a blank line in `tables_check`, which
is one complaint and not one per row.  Nothing in `pyclassinformer/` changed, so
the statements, branches, coverage, the handlers and the 125 findings stand
still; the tools' 581 missing statements are 532, `bounds_check.py` is 55%,
and the checks that read the sources now see **4216 calls, 0 wrong**.

Round 258's eleven tests are the machine between the table and the tests it
holds: `_run` copies the tree, moves one line, runs the modules a case names and
answers killed or survives, and no test had ever called it -- `check` only reads
the table, and `sites` and `edges` had been run by hand.  On a two-file stand-in
a mutation a test notices is killed, one no test notices survives (the direction
that turns a gate into a rubber stamp), the tree is not the copy that moved, and
`_purge` walks into the folders for the bytecode a same-second edit hides
behind.  The rest stub the machine and read what `run`, `edges` and `sites`
print: the count of the ones that agree, `--only`, the single-site row that is
not a site to move, and the row a disagreement belongs to.  That last one found
the line that did not say it: an edge is the row that moves nothing, so its line
reads "-- why" whether or not the copy was the same, and an edge a test killed
printed the same words as an edge that held -- only the count said so.  It says
so now.  `bounds_check.py` is **91%**, and the tools' 532 missing statements are
474; nothing in `pyclassinformer/` changed, so the statements, branches,
coverage, the handlers and the 125 findings stand still, and the checks that
read the sources now see **4237 calls, 0 wrong**.

Round 259's twelve tests hold the last of the walks -- the one that reads where
a line and a file stop -- and the gate it walks with.  `tools/whitespace_check.py`
is the sixth gate in CI: a markdown line may end in exactly two spaces, which is
a line break, and in nothing else; no line of any other file ends in whitespace;
a `.py` holds no tab; no file carries a carriage return; and every file ends in
one newline, with a picture not asked because it has no lines.  On this tree it
found ten ends no gate had looked at, the two of them in the tool's own words:
`sdk_check` printed `0 unknown: ` and `0 nowhere: ` -- a colon and a space in
front of nothing -- and the block of the API document that quotes those lines
verbatim had copied the space, so the fix is in both, and the two lines print
`0 unknown` and `0 nowhere` now.  The rest were four README lines, one API line
and one test line that stopped in a space (three of the README's ending in
three), a JSON file written throughout with carriage returns, a module that
ended in a blank line, and `LICENSE.txt`, which had no newline at its end.  The
suite's own `tests/test_whitespace_check.py` asks each rule of a stand-in file
and the whole of this checkout of the real one; nothing in `pyclassinformer/`
changed, so the statements, branches, coverage, the handlers and the 125
findings stand still, and the checks that read the sources now see **4264
calls, 0 wrong** and **1003 templates, 913 countable and all filled, 90 the
walk cannot count**.

Round 260's nine tests hold the last of the walks -- the one that reads the bytes
under a line -- and the gate it walks with.  `tools/encoding_check.py` is the
seventh gate in CI: every `open()` in a text mode, and every `Path.read_text()`
and `Path.write_text()`, names its `encoding=`, because Python's default is the
encoding of the machine rather than of the file, and a test that writes a
fixture and reads it back is testing the platform as much as the code.  It found
**56** text calls that left it to the machine, all of them in `tests/`, and none
of them ever failed: every fixture in the tree is ASCII, which is exactly why
the first non-ASCII one would have arrived on somebody else's machine.  The walk
is over the syntax tree, so a call that wraps over three lines or writes its
mode as a keyword is read like a one-line one, a binary mode is not text and is
not asked (sixteen calls read bytes), and `os.open()` answers a descriptor and
has no encoding to name.  Nothing in `pyclassinformer/` changed, so the
statements, branches, coverage, the handlers and the 125 findings stand still,
and the checks that read the sources now see **4284 calls, 0 wrong** and
**1005 templates, 915 countable and all filled, 90 the walk cannot count**.

Round 261's ten tests are the bound on every process, and the one answer the
mutation walk did not have.  `tools/timeout_check.py` is the eighth gate in CI:
every `subprocess.run`, `subprocess.call`, `subprocess.check_output`, `subprocess.check_call` and
`Popen` names `timeout=`, `os.system` and `os.popen` are refused because
no bound can reach a shell, and nothing waits for a person, because CI's stdin
is not a terminal.  It found two spawns without a bound, and the first of them
is the one that mattered: `tools/bounds_check.py` spawned a mutated copy of this
suite once per case with no limit at all, so a mutant that made a test loop hung
the walk in silence and the walk would have reported nothing.  `_run` passes
`TIMEOUT` (half an hour: the slowest module is three minutes, so this is not a
limit a real test meets) and answers **hung** when the tests do not finish --
neither "killed", which would be the one answer the file may never invent, nor
"survives" -- and `run`, `edges` and `sites` print it and count it as a
disagreement.  The other spawn was a `git` call in `tests/test_hygiene.py`, and
it names 300 seconds now.  Nothing in `pyclassinformer/` changed, so the
statements, branches, coverage, the handlers and the 125 findings stand still,
and the checks that read the sources now see **4303 calls, 0 wrong** and
**1010 templates, 919 countable and all filled, 91 the walk cannot count**.

Round 262's six tests are the last statement of six gates and three branches of
a seventh.  Writing them found the shape of the loss they were looking for: the
new class was given the name of round 214's (`TheGatesAsPrograms`), Python kept
the later definition and the earlier class's four tests vanished -- no error, no
warning, a green suite and four fewer tests.  The column is what noticed: 2401
where the arithmetic said 2405.  Every one of the eight tools ends in `sys.exit(main())`, and the
suite called `main()` directly, so the line that turns a `main()` into a program
was the only statement six of them had never run -- along with everything on the
other side of it: the interpreter's path, the status a shell and a workflow read,
and output as a file rather than as a string.  Nine commands now run as
programs, each the one its own step in the workflow runs and each with a bound on
it (round 261's rule), and one of them is red on purpose, because a program that
cannot say no is not a gate either way.  The three others are branches of the
whitespace walk nothing had written: a file that is not UTF-8, an empty file, and
a line that ends in a space and a tab -- and that last one found the complaint
wrong twice, because it counted only the run of whitespace at the very end, so a
space before a tab went unmentioned, and it carried a sentence about markdown
line breaks that has nothing to say about a `.py` file.  It says what is there
now.  Nothing in `pyclassinformer/` changed, so the statements, branches,
coverage, the handlers and the 125 findings stand still, and the checks that
read the sources now see **4312 calls, 0 wrong** and **1010 templates, 919
countable and all filled, 91 the walk cannot count**.

Round 263's one test came out of the first run of the SDK comparison against the
SDK itself.  That comparison needs a checkout of `github.com/HexRaysSA/ida-sdk`,
which is not vendored here, so it had always been the hand run nobody made: this
round cloned `releases/9.5` -- seven seconds, 322 MB -- and ran it.  Everything
the documentation states was true but one line, and it was wrong by twelve:
**1570 resolved, 12 hard errors** where the block says 1582 and none.  All twelve
were the same mistake and it was this repository's own: rounds 260 to 262 wrote
stand-in fixtures whose complaint a test quotes, so four test files held a
sentence naming a line of a `sample.py` that no SDK has, and `citations` reads
every string of the tree -- each of those sentences was a citation.  They are
built at run time now, and the comparison is green: **1582 resolved, 0 hard
errors**, `counts` agreeing on all **20** summary lines, every check of `all`
exiting 0 against the release.  The new test is that rule without an SDK: a
citation-shaped string names a file of this tree, a name a document cites, or one
of the three the SDK has and no document cites.  Nothing in `pyclassinformer/`
changed, so the statements, branches, coverage, the handlers and the 125 findings
stand still, and the checks that read the sources now see **4313 calls, 0
wrong** and **1010 templates, 919 countable and all filled, 91 the walk cannot
count**.

Round 264's one test came out of reading the runs the workflows make.  Of the
three jobs, `sdk` and `tests` had both said green or red for a reason that could
be read in the source, and `codespell` had been **red on every push for two
rounds** -- fourteen to twenty-three seconds each time, since round 262 -- and
nothing in the repository looks at that.  Reproduced by hand with the same
command the action runs (`codespell --ignore-words-list=struc,ptd,referers .`),
it was one line: a fixture written in round 262 to test what a file that does not
decode does spelled a three-letter word around one latin-1 byte, and the
dictionary wanted it spelled another way.  The fixture is one byte now, the job
is green, and the round's test is the rule without the tool: a bytes literal of
the tests that is not UTF-8, and is not a picture's magic, holds no three-letter
word -- which is the only shape that mistake had yaml-free and offline.  Nothing
in `pyclassinformer/` changed, so the statements, branches, coverage, the
handlers and the 125 findings stand still, and the checks that read the sources
now see **4313 calls, 0 wrong** and **1010 templates, 919 countable and all
filled, 91 the walk cannot count**.

Round 265's twenty-one tests came out of asking the question this file exists to
answer of the file itself, which is the one place it had never been asked.  The
user's subject was "everything unknown, doubtful, hard-coded or unimplemented";
§5's numbers, §6's doubts, §12's statements and §13's names each had a gate, and
§10 -- the branches no run has taken -- had a table of counts per module, a table
of eleven sites it had once been cheap to cover, and a paragraph saying that *the
four sites named above are what the rest look like*.  Measured, that paragraph
was wrong twice.  Seventeen of its fifty-one branches were a fixture a test could
build in a few lines: a chooser row with no colour (the fallback replaced a
colour it should have kept, and no test said so), a widget that is not a
`QMenu` in the list `allWidgets()` answers, `parse_rtti()` handed a config, a
verbose dump of a vftable with no method and no caller, `render()` of a parse
that found nothing, a second export record of the wrong kind, a subobject whose
path list is empty, two zero-argument reads of a vftable, three arguments of the
port's own walks, and a teardown in a session that never made the icon.  The
other thirty-four are a `database`, a `guard`, a `call` or an `ida` -- and not
one of them a `refusal`, which is the first of the two kinds the paragraph had
named.  The fifteen tests that took them are in nine modules; §10's second table is now one row
per remaining arc, written by `branches` from the same coverage run as the counts,
with `BRANCH_ANSWERS` holding a kind and a sentence for each and the command
failing in both directions.  The round also found a placeholder the documentation
had shipped with: round 264's paragraph wrote the call count as four `N`s,
where the digits of a number belong, and no gate saw it -- because the three
count checks only ask that *some* paragraph holds
the number and round 263's was still the tree's.  It says 4313 now -- the number
that tree measured, run from a worktree at `9dc8b18` -- and `test_docs` refuses a
run of four `N`s in any document.  Nothing in `pyclassinformer/` changed, so the
statements, coverage, the handlers and the 125 findings stand still, and the
branches of this column are the only figure that moved: **51 half-taken branches
became 34**.  The checks that read the sources now see **4369 calls, 0 wrong**,
**1021 templates, 930 countable and all filled, 91 the walk cannot count** and
**278 names over 17 modules, 664 calls, 26 probes, 0 missing**.
Round 266's fourteen tests came out of asking §6's last sentence what it was
actually about.  It is ``-- a name prefix is a guess`` at
`method_classifier.py:275`, and it is about the **kind** of a function's name --
whether the database says IDA made it (bytes.hpp:927/933/943) -- not about a class:
round 209 retracted the reading that a class is guessed from a prefix, and §9.3's
row still said "the class is named after the longest prefix a symbol has", which is
code the package has never had.  The guess beside it was written down twice: seven
prefixes in `pci_port.AUTO_NAME_PREFIXES` and three in the classifier's inline tuple
(`sub_`, `unknown_`, `nullsub_`).  On a database that cannot be asked --
`name_kind()` answers `None` when any of the three predicates is missing -- the two
modules therefore disagreed about the same name in both directions: IDA's own
`thunk_140001020` and `j_sub_401000` were kept unrenamed by the classifier and
counted as IDA's own by the port, and a name somebody wrote, `unknown_thing`, was
renamed because `unknown_` is wider than `unknown_libname_`.  No test had ever
entered that fallback, which is how it could rot for a hundred and eighty rounds: it
is a conditional expression, and coverage does not count one as a branch, so §10's
table of the 34 arcs could not see it either -- the same shape of gap as the walks
of rounds 194 to 229, a decision no table asks about.  The fix is one list:
`ida_compat.AUTO_NAME_PREFIXES`, the seven prefixes, with `is_auto_name()` beside it,
read by `pci_port.is_auto_name()` (its name kept, because the port's preview and
its tests call it) and by `rename_func()`'s fallback.  The
block went to the end of `ida_compat.py` rather than beside `name_kind()`, and the
two rewrites are line-neutral: twenty citations name this module's lines and §10's
keys are line numbers, so a round that moved them would rewrite sentences it did not
write -- the same reason §10's table is unchanged.  The fallback is entered from both
sides now: a name IDA made is still renamed, a name that begins with none of the
prefixes is kept, and the two modules answer alike.  The three statements the new
function needs take the package to **6035**, the branches stay **2446** (one `and`
left `pci_port.is_auto_name()` for `ida_compat`), the 34 half-taken arcs are the
run's, the findings are **125 (125)**, and the citations grew by six -- the three
header lines this paragraph quotes, the two the docstring names, and `py_idaapi.py:60`
in a test -- to **1659**, all of them against the pinned SDK `04c0a98`.  The first
push of the round was red in the one job nothing runs by hand: the sentence above
carries a citation, it was added after the last run that counts them, and the row
and the block still said 1658 -- so `sdk_check.py counts` now prints which commit
the checkout is before the numbers, and says so when it is not the one the
workflow pins, because a run against another SDK answers other numbers in the
same clean voice.  The other seven tests are `TestWhichCheckoutThisIs`: the pin read
out of the workflow, a checkout at it, one at another commit, one with no git
history, a `git` that cannot be run, and a copy of the tools with no workflow
beside them -- the six answers of one line, so the line cannot go quiet.  The checks that read the sources see **4388 calls, 0 wrong**,
**1028 templates, 933 countable and all filled, 95 the walk cannot count** and **278
names over 17 modules, 665 calls, 26 probes, 0 missing**: the new tests call the
package nineteen more times, fill four more templates -- and four of them with a
name on the right, which the walk cannot count -- and ask the model for one more
name.

Round 267's five tests came out of §10's table, which the round before had just
written as one row per remaining arc.  Three of the 34 arcs sit in the two
functions that write a function's comment -- `pci_annotate.collect_roles()`
fills the list, `pci_port.apply_plan()` says a refusal once per reason -- and
none of the three had ever been taken.  The first two could not be taken, and
that was the finding: the `if text not in roles[vfea]` is there to stop one
function being named twice, and it could only see *identical* text, while
`_note()` puts "subobject: Base2 at +0x8" on the roles of every vftable of a
many-inheritance class.  Two shapes name
one class twice, and both are what a compiler emits: one implementation in both
subobjects (the second vftable's slot holds the primary's function), and the one
constructor that stores both vftable pointers, which references both vftables and
is therefore a "possible constructor/destructor" of each.  The comment read
"virtual method of Derived (Derived: Base1, Base2); virtual method of Derived
(Derived: Base1, Base2; subobject: Base2 at +0x8)": the second line tells a reader
nothing the first did not, and `MAX_ROLES` counts *lines*, so a class with three
subobjects spent the whole comment on one name and pushed a different class into
"and N more" -- a comment that hides a class it had room for.  A role is a class,
not a subobject, so the function comments no longer carry the note
(`_note(col, subobject=False)`) and the vftable's own comment and the slot's
keep it, which is where a reader is asking which vftable this is.  The third arc
is the same rule at the other end of the tool: a port file with two
600-character template names has two slots this database cannot name and says so
once, counting both.  The fixture is the harness, not a patch: a real constructor
of a class with two bases references both vftables, so `MI_CLASSES` plus one
`add_xref` is the shape, and `TestOneRolePerClass` builds it four ways -- the two
subobjects, the constructor, the vftable comments the note stayed on, and the
budget, where `Derived` owns two subobjects and is listed once beside two other
classes.  The package gains **one statement and two branches**, and §10's table
falls to **31 arcs** (20 `database`, 5 `guard`, 3 `call`, 3 `ida`) with three
answers deleted because the branches they described are taken.  The docstring that
explains why pushed `pci_annotate.py`'s lines down, and this file cites them by
number: the three §10 rows in that file are renumbered, §5's `MAX_ROLES` row moves
with them, the six citations of the file's `except` lines in the API document move
by four, and the citation count is **1653** -- six fewer than last round, which is
those two deleted §10 rows each losing its two citations and nothing else.  The checks that read the sources see
**4394 calls, 0 wrong**, **1029 templates, 934 countable and all filled, 95 the
walk cannot count** and **278 names over 17 modules, 667 calls, 26 probes, 0
missing**.

Round 268 asked these four lists -- the rows that say what is not implemented,
what is doubtful, what is hard-coded, what is unexecuted -- to prove themselves,
and then asked the gate that holds them to prove *it*.  Three sweeps came back
empty: no undisclosed `TODO`, `FIXME`, `XXX`, `HACK` or `NotImplementedError`
anywhere in the package or the tools; no test skipped, expected to fail or
conditional on this machine, which `tests/test_the_tests.py` already forbids by
syntax tree; and a 150-seed random fuzz of the whole pipeline -- random class
graphs through `harness.parse`, `annotate` twice, the three reports, and a port
file applied back onto an identical database -- with no class whose names,
offsets, comments or report rows disagreed, and no port that wrote a name the
file did not carry.  The gate did not survive the same question.
`.github/workflows/tests.yml` runs thirteen commands; `GATES` in
`tests/test_workflows.py` named five of them, and nothing compared the two, so a
step deleted from the job was a gate that stopped running with the suite green --
the failure that module was written for, one level up.  Two of the eleven
scripts in `tools/` were in no job at all: `census.py check` is a gate the
README's list already told a reader to run, and `bounds_check.py check` -- the 25
rows of §5 against the lines they cite -- was in no list either, which is how it
stayed out of the job.  Both are steps now, and `bounds_check.py check` is in the
README's list, `GATES` is the job's own
list in the order it runs them, and `tests/test_workflows.py` holds it in both
directions -- a step the job runs that the list does not name fails, and a name
that no step of the job runs fails.  The other side of the same rule is
`HAND_RUN`: a script in `tools/` that no job runs has to say there what it
needs -- `sdk_check.py` a checkout of the SDK, which is the `sdk` job and names
it; `ida_probe.py` a live IDA, which no job can have -- so a tool added to the
folder tomorrow is a red suite until it is a step or a reason with a sentence.
Both directions were proved by breaking them, not by argument: deleting the
encoding step reddens two tests, and a new unrun `tools/zz_probe.py` reddens
one.  The same rewrite closed three templates the walk could not count (the
right side of a `%` is a name it does not follow to its assignment) by writing
them as `.format()`, so the blind spot falls from 95 to 92 -- and the paragraph
in §8 below and item 131 of the API document that said the job runs "the four
gates that need no SDK" say ten now, in a parenthesis, because the history
beside them is still what happened in round 187.  The checks that read the
sources see **4401 calls, 0 wrong**, **1033 templates, 941 countable and all
filled, 92 the walk cannot count** and **278 names over 17 modules, 667 calls, 26
probes, 0 missing**; the suite is **2449 tests**, and the package is untouched,
so §10's 31 arcs, the 6036 statements and the 2448 branches are the ones round
267 left.

Round 269 asked the port tool's *sums* -- the four sentences its counters make --
over databases and port files that are generated rather than written.
`tests/test_port_invariants.py` builds twenty of them: a source database out of
four fixtures (single inheritance, multiple inheritance, a class the first one
does not have, non-ASCII names), half of the seeds with one of the three damaged
method lists (a walk that stops early, two slots of one function, two classes
sharing one), a port file with a dozen kinds of damage done to it, and a *second
copy* of the same database to apply it to.  Five things are asked of every seed:
the preview writes no name, its counters are the run's field for field, the slot
counters add up to the slots of the matched vftables, `renamed` is the number of
names that changed, and `added` the number of functions that were made -- and a
sixth that keeps the fixture honest: the cases the sums are about (`no_name`,
`too_long`, `not_a_name`, `taken`, a comment that travels) still happen in the
twenty, because a fixture that stopped reaching one would leave five green tests
of nothing.  `same` and `kept` cannot come out of a database whose functions are
all `sub_...`, so each has a fixture of its own -- the second port of one file
(idempotent: `renamed` is zero and four slots are `same`) and a name an analyst
typed, which stays and is at its address afterwards.

The second of the sums was broken, and it took a generated case to see it: a name
the file gives two slots was counted as a rename by the preview and as a refusal
by the run, because the preview had written nothing and never asked IDA whose the
name was.  `set_name()` answers `0` for a name another item holds (`name.hpp:49`)
and this tool never passes `SN_FORCE`, whose answer is a variation of the name
nobody asked for (`:81`) -- so the write was going to fail, and a preview that
promised it promised something the run could not do.  `get_name_ea()`
(`name.hpp:279-288`) answers before either path writes, and a new counter,
`taken`, says the name is another item's, in a sentence that names both
addresses.  The model had no `get_name_ea` at all -- the SDK's own call, and one
this repository had never asked for -- so it is a function of
`tests/mock_ida/ida_name.py` now, with its `from` argument on the §4.30 list of
parameters the model never reads (the model's names are one table and global,
which is why the port tool asks with `BADADDR`).  The other direction needed the
preview's own bookkeeping: the tool never deletes a name, so a name an earlier
slot has freed is one a later slot can take, and a preview that looked only in
the database would refuse a write the run makes -- the run that would have
renamed that function is `would_write`, and both directions have a test.  The old
test that named the duplicate now expects `taken` and the two addresses; a
`get_name_ea()` that *raises* is still "cannot tell", the write goes ahead and
the counters say `failed`, which is its own test too.  Three statements of the
new code were entered by nothing when it was first written and are entered now:
the equality at the top of `_same_item()` (a name belongs to an item, and the
address that holds it and the address a slot names can be two addresses of one
function), the `except` of `get_name_ea()`, and the preview's `taken` branch
inside the pass that *makes* functions (`add_funcs`, two functionless slots and
one name between them).  The gate that holds §10 lost an arc on the way: the
`if by_class:` of `format_plan()` had never run its false side, and a plan whose
every match came through the mangled name or a base class takes it now, so the
table of the branches no run took falls to **30** arcs (19 `database`, 5 `guard`,
3 `call`, 3 `ida`) and no statement of the package or the plugin file is left
out.  The checks that read the sources see **4454 calls, 0 wrong**, **1068
templates, 976 countable and all filled, 92 the walk cannot count** and **279
names over 17 modules, 677 calls, 26 probes, 0 missing**; the suite is **2468
tests**, the package is **6068 statements with none unexecuted** and **2464
branches**, of which **30** are half-taken and each is a row with a reason; the
model is **122** functions and **615** names, the citation count is **1669**
(1084 naming a symbol their module exports, 125 the comment for a parameter, 460
pointing into code) and the 112 quoted phrases are all in the file they cite.

Round 270 asked the *report's* sums the question round 269 asked the port tool's:
on a database nobody wrote by hand, do the three surfaces and the summary tell
one story?  `tests/test_pipeline_invariants.py` builds twenty-four hierarchies --
one to five classes drawn from ten names (one outside ASCII, a class whose name
carries a `<`, and two templates whose argument lists carry a `,`), a base about
half the time and a second base for three tenths of those, one to four slots per
vftable, a second vftable at `+0x8` or `+0x10` for two fifths of the classes that
have a base, both pointer widths, and one seed in four with a method list a walk
stops in -- and asks the four accounts to agree.  Eight tests: the JSON, the CSV
and the dump are the same eleven fields row for row (a class with two vftables is
two rows a reader has to tell apart by their offset, and the dump's label carries
it); the summary's eight counters are derivable from those rows (`classes` with
two vftables counted once, `multiple_inheritance` the `M` flag and not a second
base, `ref_funcs` the address of each referrer, and `abstract_classes` the
classes with a pure slot rather than the rows); every class and every slot is
named in a comment; a second `annotate()` counts nothing and changes nothing; the
port file of the same run says the class, the offset, the slot count and the
names of the report, and the text of that file reads back to it.  A ninth keeps
the fixture honest, the way round 269's does for its counters: the shapes the
eight are about -- both widths, two vftables of one class, multiple inheritance,
a name outside ASCII, a template with a comma, a stopped walk, a row at an offset
-- all still happen in the twenty-four, and a change to the generator that
stopped one of them would be a red test before the others could call themselves
covered.  The eight share one build per seed, so the module costs a fifth of a
second and the suite's slowest test is not this one.

No product bug came out of it, and that is the answer the round has to be able to
report: the three surfaces have been compared by `TestTheFormatsAgree` over
fixtures somebody had thought of, and twenty-four generated databases say the
same thing about cases nobody did.  What the writing
caught was in the test itself, twice.  The generator gave a class at most one
base, so its comparison of `multiple_inheritance` could never have been about
anything; and a class given two bases was written with the flags the builder
defaults to, which is not `CHD_MULTINH` -- the counter would have compared zero
with zero and passed, which is the failure round 268 spent a paragraph on at the
level of the workflows.  Half of the two-base classes now leave the bit clear, so
a summary that counted bases where it means the flag is red on a case that
exists, and the fixture test says so if the shape ever stops being generated.

A test-only round still has to prove its assertions can fail, so each of the
eight was broken on a copy of the tree, one at a time, and each break reddened
the test that names it: a vfunc counted twice and multiple inheritance counted by
bases fall in `test_the_summary_is_what_the_rows_say`; two CSV cells swapped and
a dump label without its offset fall in
`test_the_three_surfaces_hold_the_same_rows`; a changed annotation prefix falls
in `test_every_class_and_every_slot_is_described`, and a comment write that
changes nothing but is counted falls in that test and in
`test_a_second_annotation_writes_nothing`; a port file whose `slots` is one too
many and a stopped walk whose reason is called `limit` fall in the last two.  The
harness copies the tree per break, edits it and runs the module; it is not
committed, because a test that rewrites the package to see whether another test
notices is a test that can edit the repository it is guarding.

The numbers: 2460 tests became **2468**, in a module of its own; the checks that
read the sources see **4476 calls, 0 wrong**, **1068 templates, 976 countable and
all filled, 92 the walk cannot count** and **279 names over 17 modules, 677
calls, 26 probes, 0 missing**; the **6076** statements with none unexecuted, the
**2468** branches with **25** half-taken, §10's **25** arcs, §5's **134**
literals in **34** values, the **141** rows (**32** cited, **8** probed), the
**112** quoted phrases, the model's **122** functions and **615** names and the
citation count **1658** all stand, and the five documents hold **1142** rows in
**109** tables.

Round 271 took the section below at its word.  §10 says its ``database`` rows --
*"a file whose shape the corpus does not have"* -- are a fixture a later round
could build, and `tests/test_the_missing_shapes.py` builds four of them, each of
which takes the arc it was written for: a database whose first segment is not the
code one (a ``.rdata`` merged below ``.text``, where "the first segment" and "the
segment that says CODE" are two different answers, and a plugin that took the
first would report nothing on an ordinary binary); a base class descriptor whose
hierarchy pointer was zeroed (the base keeps its name, the one field that is
missing is missing, and the locator is commented anyway); a class type that lists
one base name twice; and a vftable IDA only names ``off_...`` with no locator
pointer in front of it, which the tree names ``vtable__Dog``.  Five arcs were
taken by the four -- the fourth took two, the ``eas`` table's walk over the same
damaged descriptor and the tree's naming of the row -- so §10 falls from **30** to
**25** (14 ``database``, 5 ``guard``, 3 ``call``, 3 ``ida``).

The third shape is where the round found something.  `base_names_from_types()`
answers the base class *names* of a class type, and a type can hold one name
twice -- two base class members of one name, which is what a flattened or a
hand-written structure looks like.  The note of the parse, the dump and the JSON
printed the list as it came: ``Dog -> Animal -> Animal -> Beast``, a chain that
visits one class twice, which is not a hierarchy any class has.  The port file
said ``Dog -> Animal -> Beast``, because the names it composed were matched
against a vftable and it had dropped the repeat since round 238 -- and the tree
was right only by accident, the folder refusing a second entry of one name
without a word.  One run, four accounts, two answers (and a fifth that agreed for
a reason it did not have), and the surfaces a reader trusts first were the wrong
ones.  `base_names_once()` is the rule now -- no empty name, no
repeat, in the order the type gives them -- and the four surfaces that show the
names pass through it: the note, the dump and the vftable comment (through
`hierarchy_from_types()`), the JSON's ``hierarchy_from_types``, and the tree's
one row per base.  `col.type_bases` is *the record* and keeps what the type
holds, so the fix was not to edit the record until the sentence agreed with it;
the port's own dedupe stays, and the arc it guards is one of the five this round
took.

The helper went into the module the documents cite most, and moving lines in it
moves every citation of them: `msvc_rtti.py` grew by 26 lines at line 798, and
the round re-anchored 57 of the 71 citations of that file in the three documents
(39 of the 50 in this one, 15 of the 18 in the API document, all 3 of the rows of
`docs/real-ida-checks.md`), 6 rows of `tools/bounds_check.py`, 9 keys of
`BRANCH_ANSWERS` and the three `PINS` of `tools/rows_check.py`, with a map from
the old file to the new one rather than by hand.  Each gate that holds one of
those reddened before it was green -- `census` on three literals whose §5 rows
cited the line the literal used to be on, `rows_check` on a `PINS` and on a bare
line reference inside a §6 cell, `hygiene` on a scale whose row had moved, `test_docs`
on a citation that landed on a blank line -- which is the section's point: the
bookkeeping is checked, so it can move.

The numbers: 2468 tests became **2481**; the checks that read the sources see
**4476 calls, 0 wrong**, the same **1068 templates, 976 countable and all
filled, 92 the walk cannot count** and **279 names over 17 modules, 677 calls, 26
probes, 0 missing**; the package is **6076** statements with none unexecuted and
**2468** branches, of which **25** are half-taken (each a row of §10 with a
reason); §10's rows fall to **25**, §5's **134** literals in **34** values stand,
the **141** rows (**32** cited, **8** probed) stand, the **112** quoted phrases
stand, the model is **122** functions and **615** names, and the citation count
falls to **1658** (1084 naming a symbol their module exports, 125 the comment for
a parameter, **449** pointing into code) -- eleven fewer into code, because the
rows of §10 that were taken each cited a line of the package and are gone from
the table.

Round 272 went looking for a shape the corpus did not have and found the answer
somewhere else.  The shape was a class hierarchy descriptor whose
``pBaseClassArray`` was unmapped, and every surface agreed about it -- the count
of base classes was kept, the hierarchy was empty, the JSON said ``base class
array 0x... is not mapped`` and the vftable comment said ``ignored, base class
array 0x... is not mapped`` -- so the probe is recorded as *checked and clean*
rather than fixed.  What the round did find was in the port tool, while asking
the same question of a different field: `complete` is the one key of a port file
that decides whether a method list may name the slots of this database, and its
module promises that a list is complete only when **neither** the walk nor the
end check stopped.

Only one of the two producers of a port document read the second reason.  The
report of a run whose end checks all raised (``ida_bytes.is_struct`` does not
answer the question, which is a build whose ``ida_bytes`` is older than the
check, or a damaged database) says ``structure_check_failed`` and names the slot
of every vftable, and the document *converted* from it -- by
`document_from_report()` -- marks every row ``complete: false``.  The document
**saved** from the same run, by `collect()`, marked the same rows
``complete: true``: it read ``msvc_rtti.walk_stopped()`` and not
``msvc_rtti.end_check_unchecked()``.  The plan of the two files then said two
different things about one database: the saved file matched its two vftables
(``Port plan: 2 vftables can take names (2 by class name)``), the converted file
matched none, and the names the saved file wrote were read off lists whose tail
may belong to the next structure -- the thing the module's own first page calls
worse than no name.

The row carries the second reason now, beside the first: ``end_check_failed_at``
is the slot the check raised at (``null`` when it did not), `complete` is false
for either reason, and both producers write the same two keys -- so the two
documents of one database agree field by field, which is the invariant
`tests/test_port.py`'s `TestTheTwoFilesAgree` now asks with the end check
raising.  `ROW_ABSENT` holds the two addresses a whole list does not have, so
`document_problem()` accepts ``null`` in either and refuses text in both, and
`_not_whole_text()` gives the refusal the words of the reason that fits:
``may include slots that belong to the next structure (its end check raised at
0x...)``, where both reasons used to be ``is short (it stopped at an unknown
slot)``.  ``FORMAT_VERSION`` is not bumped: a file without the key still reads
(a writer that knew only the walk answered `complete` itself), and an older
reader of a new file honours ``complete: false`` and loses only the address --
the sentence it prints then is the short one, which is the wrong *why* and the
right *no*.  The sentence `read_document()` prints for a report was rewritten
with it: it said a method list counts as complete only when neither stopped,
which read as a difference between the two files, and the rule is the same one.

The file grew by 38 lines, and moving lines moves every citation of them:
44 citations of `pci_port.py` were re-anchored (26 in this document, 10 in the
API document, 5 in the tests, 3 in `tools/inventory_check.py`) from a map of the
old file to the new one, with the two rows of `tools/bounds_check.py` that name
a line of it (the ``MAX_WARNINGS`` constant and the comparison at its edge) and
four keys of `BRANCH_ANSWERS`.  Each gate reddened before it was green --
`bounds_check` on both rows, `test_docs` on two citations that landed on a blank
line, `inventory_check` on the two `#` comments the new code writes (and on the
sample output and the walk table of the API document), `tables_check` on the row
this section gained, `calls` on the count the new `format()` calls change.

The numbers: 2481 tests became **2487**; the checks that read the sources see
**4497 calls, 0 wrong**, **1069 templates, 977 countable and all filled, 92 the
walk cannot count** and **279 names over 17 modules, 677 calls, 26 probes, 0
missing**; the package is **6086** statements with none unexecuted and **2472**
branches, of which **25** are half-taken (14 ``database``, 5 ``guard``, 3
``call``, 3 ``ida``); §10's rows stand at **25**, §5's **134** literals in
**34** values stand, the **141** rows (**32** cited, **8** probed) stand, the
**112** quoted phrases stand, the model is **122** functions and **615** names,
the citation count stands at **1658** (1084 naming a symbol their module
exports, 125 the comment for a parameter, **449** pointing into code), and the
five documents hold **1145** rows in **109** tables.

Round 273 asked the question of round 272's own database of a different surface.
That round built a class whose hierarchy descriptor points at a base class array
that is not mapped -- the parser warns and goes on, which is what it should do --
and asked the *port file* what it then reports; the answer was right.  This round
asked the *tree*.  A class gets one ``vtable__`` row per vftable, and the rows are
told apart by the base class a subobject belongs to (``vtable__Derived for
Base2 (+0x8)``); a hierarchy the parser had to ignore names no base class, so both
rows of ``Derived`` were ``vtable__Derived``, ``add_entry()`` answered ``-1`` for a
name its folder already held, and `add_item()` adds a row only when that answer is
not ``-1`` -- so the second vftable was in neither the folder nor the tree's own
list, with nothing said, while the dump, the JSON, the CSV and the result list had
two rows for the class.  One run, four surfaces, and the tree was the one that
lied.  The name of a subobject now carries the offset when no base class can carry
it (``vtable__Derived (+0x8)``), so one vftable is one row whatever the hierarchy
says, and the naming of a database whose hierarchies are whole is unchanged.  The
invariant is asked twice: `test_ui.py`'s `TestMethodTree` counts the ``vtable__``
items of the ordinary fixture against its vftables and refuses two rows of one
name, and `tests/test_the_missing_shapes.py` builds the shape (the fifth of §10's
``database`` rows: a class with two vftables and a base class array that is not
mapped) and counts the four surfaces.  With the old `mc_tree.py` the two tests say
``4 != 3`` and ``1 != 0``.

The file grew by 9 lines, and moving lines moves every citation of them: 41
citations of `mc_tree.py` were re-anchored (37 in this document, 4 in the API
document) from a map of the old file to the new one, and the tests' own two were
written against the new lines.  Each gate reddened before it was green --
`test_docs` on the citations the 9 lines moved, `tables_check` on the row of §2,
`calls` on the five call sites the naming branch adds (and the one template), and
`test_the_missing_shapes.py`'s own docstring on a line number that had moved under
it.

The numbers: 2487 tests became **2492**; the checks that read the sources see
**4502 calls, 0 wrong**, **1070 templates, 978 countable and all filled, 92 the
walk cannot count** and **279 names over 17 modules, 677 calls, 26 probes, 0
missing**; the package is **6088** statements with none unexecuted and **2474**
branches, of which **25** are half-taken (14 ``database``, 5 ``guard``, 3
``call``, 3 ``ida``); §10's rows stand at **25**, §5's **134** literals in
**34** values stand, the **141** rows (**32** cited, **8** probed) stand, the
**112** quoted phrases stand, the model is **122** functions and **615** names,
the citation count stands at **1658** (1084 naming a symbol their module
exports, 125 the comment for a parameter, **449** pointing into code), and the
five documents hold **1146** rows in **109** tables.

Round 274 asked whether the inheritance the tool reports is one inheritance, and
built the two shapes the corpus could not build to ask it: a hierarchy three deep
(``C : B : A``) and a base class reachable twice (``D : L, R`` with both deriving
from ``Top``).  The fixture builder had to come first.  It wrote the class and its
*direct* bases, gave every entry after the class zero ``numContainedBases`` and put a
repeated base at its *first* occurrence's offset -- an array no compiler writes, so a
path deeper than two could not be described at all and a diamond could not be built.
It walks the class table now and writes what MSVC writes: the class, then every base
in depth-first order, each with the number of entries its own hierarchy holds and the
offset of its subobject.  The fixtures that existed before are byte for byte the same
image, on both widths.

The second shape found the defect.  The disassembly comment of a subobject's vftable
named the *deepest* class of its hierarchy path.  In the diamond the path of the
vftable at ``+0x8`` is ``D -> R -> Top``, and ``Top``'s subobject sits at ``+0x8``
too, so the comment said ``subobject: Top at +0x8`` about a vftable the dump, the
list's ``Hierarchy`` cell, the CSV's ``Owner``, the JSON's ``owner`` and the Method
Classifier's row (``vtable__D for R (+0x8)``) all gave to ``R``.  Every fixture had a
path two deep, where the last entry *is* the subobject's class, so the five surfaces
agreed on every test and only a shape the corpus could not build could disagree.
`subobject_name()` scans the path from the class down and answers the first entry
whose ``mdisp`` is the vftable's offset, which is ``R``, and still answers the last
entry when no entry names the offset -- a damaged array the parser built a path for
anyway.

The two shapes are pinned three ways: `tests/test_inheritance.py` asks the array the
builder writes (contained counts and offsets), the depth of every entry of a chain
and the row of each vftable of a diamond; `tests/test_facts.py` asks the three
invariants it already asked of the multiple inheritance fixture -- the column, the
comment and the owning class are one answer -- of the diamond, where the third failed;
and `tests/test_annotation.py` asks the comment's own words, both branches of the
diamond, and the fallback for a damaged path.  With the old `subobject_name()` those
tests say ``'R' != 'Top'`` and the comment says ``subobject: Top at +0x8``.

The numbering: 21 lines of `pci_annotate.py` moved, so 12 citations of it were
re-anchored (9 in the two documents, 3 in `tools/inventory_check.py`'s branch table),
and `tools/bounds_check.py`'s row for ``MAX_ROLES`` moved with them.  Each gate
reddened before it was green: `bounds_check` on that row, `test_docs` on the two
citations the lines moved and on the count in `tests/README.md` (a file that now
imports the harness is one fewer that does not), `tables_check` on the row this
section gained, `inventory_check` on the branch answers the shift orphaned (two
without a row, three rows without a branch), `calls` on the count the new code
changes, and the suite on the one statement no test had reached -- the fallback for a
damaged path.

The numbers: 2509 tests became **2510**; the checks that read the sources see
**4516 calls, 0 wrong**, **1070 templates, 978 countable and all filled, 92 the walk
cannot count** and **279 names over 17 modules, 677 calls, 26 probes, 0 missing**;
the package is **6094** statements with none unexecuted and **2478** branches, of
which **25** are half-taken (14 ``database``, 5 ``guard``, 3 ``call``, 3 ``ida``);
§10's rows stand at **25**, §5's **134** literals in **34** values stand, the
**141** rows (**32** cited, **8** probed) stand, the **112** quoted phrases stand,
the model is **122** functions and **615** names, the citation count stands at
**1658** (1084 naming a symbol their module exports, 125 the comment for a
parameter, **449** pointing into code), and the five documents hold **1147** rows in
**109** tables.

Round 275 asked the same question of the one inheritance shape the corpus still
could not build: virtual.  A virtual base has no offset of its own -- MSVC writes
``mdisp 0`` and keeps the displacement in the vbtable, ``pdisp`` naming the vbptr
and ``vdisp`` the slot -- so the base class array cannot say by offset which
vftable of the class is which, and the parser had to decide it some other way.
It decided it by the order it scanned the vftables in: a table per class
hierarchy descriptor held *one* path per offset, and each vftable handed its
paths to the next one.  A class with two virtual bases therefore kept the first
one and refused the second everywhere.

The shape is ``D : virtual V1, virtual V2``, and every surface was wrong in its
own way: the dump, the list's ``Hierarchy`` cell, the CSV and the JSON's
``hierarchy`` read ``D: V1`` (``V2`` is an entry of the array and appeared
nowhere), and the vftable at ``+0x18`` -- the subobject of ``V2`` -- was named
``V1`` by the dump's title, the list's ``Owner``, the CSV, the JSON's ``owner``,
the Method Classifier's row (``vtable__D for V1 (+0x18)``) and the comment
(``subobject: V1 at +0x18``).

The fixture builder came first again, and it is the round's second half: a class
dictionary may name a base with its own ``(name, mdisp, pdisp, vdisp)``, which is
what a virtual base needs, and ``harness.VI_CLASSES`` is MSVC's x64 layout --
``V1`` and ``V2`` at the end of the object, ``D`` with a vftable per subobject
(``0``, ``+0x10``, ``+0x18``), ``E : D`` with the hop at the end of a three-class
chain, and ``M : B1, virtual V1``, where a plain base keeps the vftable *before*
the virtual one.  The images the builder wrote before are byte for byte the same.

The fix reads the answer from the array instead of from the scan: the class's own
vftable carries every virtual base of the object, and the n-th virtual base of
the array owns the n-th of the *last* vftables, because MSVC lays the virtual
bases out at the end of the object in the order the array lists them.  Every
other vftable answers ``-1``, ``is_path_added()`` keeps one copy of a path per
offset, and the per-class ``vi_offs`` table -- and the method that keyed it --
is gone: the answer no longer depends on which vftable the scan met first.
``_subobject_owner()`` keeps working unchanged and the comment below it now says
why: a virtual base never names its offset, and the last entry of the path is
the base that owns the vftable there.

The shape is pinned three ways and in two directions: ``tests/test_inheritance.py``
asks the array the builder writes (``mdisp 0`` for both hops, ``pdisp 8``, the
``vdisp`` slot), the path of every vftable of the three classes, and that no
vftable is left without a hierarchy; ``tests/test_facts.py`` asks the three
invariants it asked of the diamond -- column, comment, owning class -- of the
virtual fixture; ``tests/test_annotation.py`` asks the comment's own words
(``subobject: V2 at +0x18``, and that ``V1`` is *not* named at ``+0x18`` on
``D``); and the unit tests answer the offset rule directly, including the two
hops of one class and a class with more hops than vftables.  With the old
``fix_offset_final()``, seven of the nine image tests fail -- the array lists
one path, ``V2`` is on no surface and three surfaces name ``V1`` for ``V2``'s
vftable.

The numbering: two `#` comments that ``§10`` quoted are gone with the code they
explained (the admission table went from 112 quoted phrases to 110), so
``§10``'s branch row for ``is_path_added()`` was rewritten rather than
re-anchored, and ``tools/inventory_check.py``'s ``ACCOUNTED`` lost two entries and
gained none.  Nine citations of `msvc_rtti.py` moved with the lines, in the two
documents, the README and four test files; ``tools/rows_check.py``'s ``PINS``
followed three of them.  ``docs/real-ida-checks.md``'s row 9.88 gained clause
(e), the measurement this shape needs: the fixture is synthetic, a real binary
with two virtual bases is not.

The numbers: 2510 tests became **2528**; the checks that read the sources see
**4519 calls, 0 wrong**, **1072 templates, 980 countable and all filled, 92 the
walk cannot count** and **279 names over 17 modules, 677 calls, 26 probes, 0
missing**; the package is **6092** statements with none unexecuted and **2476**
branches, of which **24** are half-taken (13 ``database``, 5 ``guard``, 3
``call``, 3 ``ida`` -- the row for ``is_path_added()``'s old "already added"
arc lost its branch, so ``§10``'s table lost a row and one quoted phrase went
with the comment the code no longer writes); §10's rows stand at **24**, §5's
**134** literals in **34** values stand, the **141** rows (**33** cited, **8**
probed) stand, the **110** quoted phrases stand, the model is **122** functions
and **615** names, the citation count stands at **1658** (1084 naming a symbol
their module exports, 125 the comment for a parameter, **449** pointing into
code), and the five documents hold **1145** rows in **109** tables.

Round 276 asked it of the next shape the corpus could not build: a virtual base
that has a base class of *its own*.  ``V2 : P`` in ``D : virtual V1, virtual V2``
is ordinary C++, and the array of ``D`` is the one round 275 taught the parser to
read -- ``V2`` with its hop (``mdisp 0``, ``pdisp`` 8, ``vdisp`` 4) -- plus one
entry nobody had seen: ``P``, a plain entry (``pdisp`` -1) whose ``mdisp`` is
``+0x18``, the offset of ``V2``'s subobject.  That entry is the only place the
array states where ``V2`` sits, because a virtual base's own entry never says.

A path runs from the class down to a *leaf*, so the path of the vftable at
``+0x18`` is ``D -> V2 -> P``; ``vi_hop()`` read the hop off its **last** entry,
which is the virtual base only while the virtual base is a leaf.  ``P`` has no
hop, so the path was slotted as though ``P`` were the second virtual base, landed
on the vftable of ``V1``, and the vftable at ``+0x18`` kept no path at all.  Every
surface was wrong in its own way: the dump's ``hierarchy:`` line and the list's
``Hierarchy`` cell were empty for that row, ``Owner`` read ``D`` (the fallback for
a row with no hierarchy) where the dump's title said ``vftable of D``, the comment
said ``D at +0x18``, ``V1``'s row carried ``V2``'s path, and the parser printed
its own ``paths list ... is empty`` warning -- about a layout a compiler writes.

The fixture builder could not build it either, and that was the round's first
half: ``_walk()`` adds the parent's offset to a base's own displacement, and for
a base *inside* a virtual base the parent's offset is the ``mdisp`` MSVC never
writes (0).  A base tuple now takes a fifth item, ``at``, the offset the subobject
really sits at, and ``harness.VI_INNER_CLASSES`` is the shape on x64: ``P`` at
``+0x18`` in the array, ``V2`` at ``+0x18`` in the object, and ``D`` with the
vftable of ``P``'s subobject at ``+0x18``, which is ``V2``'s vftable.  Every image
the builder wrote before is unchanged -- the parse of all five fixtures on both
widths hashes the same before and after the change.

The fix reads the hop off the **deepest entry of the path that has one**: a path
below a virtual base is carried by that base's subobject, so ``D -> V2 -> P``
answers with ``V2``'s hop and joins the vftable at ``+0x18``.  The comment needed
the same rule from the other side: ``_subobject_owner()`` answers the shallowest
entry whose ``mdisp`` is the offset, and the only entry that names ``+0x18`` is
``P`` -- so a path with a hop now names the deepest hop when the vftable's offset
is the first offset of the class that carries a path through it (a base inside
the virtual base with a vftable of its own sits at a later offset, where the
``mdisp`` rule is right), and ``subobject: V2 at +0x18`` is what is written.

The shape is pinned four ways: ``tests/test_inheritance.py`` asks ``vi_hop()``
for the deepest hop and ``fix_offset_final()`` for the three answers of the
three vftables, then the seven image tests of ``VI_INNER_CLASSES`` -- the array
itself, a path for every vftable, the owner of each row, the hierarchy strings,
the dump's lines, and that the parser stays silent; ``tests/test_annotation.py``
asks the comment's words and the two unit cases of the rule; ``tests/test_facts.py``
asks the column and the comment to agree row by row.  With the old ``vi_hop()``
six of those tests fail -- nine counting the unit tests of the two functions --
and with the old ``_subobject_owner()`` two more do.

The numbering: two ``#`` comments and two functions changed, no function was
added or removed, so ``ACCOUNTED`` needed no entry and ``§10``'s table stands at
24 rows.  Eleven citations of ``msvc_rtti.py`` moved with the lines and fifteen
of ``pci_annotate.py`` with its two docstrings, in ``§1``, ``§5``, ``§6`` and
``docs/real-ida-checks.md``; ``tools/rows_check.py``'s ``PINS`` followed three of
them, and ``tools/bounds_check.py`` five.  ``docs/real-ida-checks.md``'s row 9.88
gained clause (f): a real binary with ``V2 : P`` inside a virtual base, because
this fixture is synthetic as the two before it are.

The numbers: 2528 tests became **2545**; the checks that read the sources see
**4539 calls, 0 wrong**, **1073 templates, 981 countable and all filled, 92 the
walk cannot count** and **279 names over 17 modules, 677 calls, 26 probes, 0
missing**; the package is **6102** statements with none unexecuted and **2484**
branches, of which **24** are half-taken (13 ``database``, 5 ``guard``, 3
``call``, 3 ``ida`` -- the same rows, moved); §10's rows stand at **24**, §5's
**134** literals in **34** values stand, the **141** rows (**33** cited, **8**
probed) stand, the **110** quoted phrases stand, the model is **122** functions
and **615** names, the citation count stands at **1658** (1084 naming a symbol
their module exports, 125 the comment for a parameter, **449** pointing into
code), and the five documents hold **1147** rows in **109** tables.

Round 277 asked it of a virtual base that has **more than one vftable of its
own**.  ``V2 : A, B`` in ``D : virtual V1, virtual V2`` is ordinary C++ (``B``
declares a virtual method of its own), and its object has four vftables where
the array has two hops: ``A``'s at ``+0x18`` -- which is ``V2``'s own -- and
``B``'s at ``+0x20``.  Round 275's rule counted one vftable per hop and gave a
class's virtual bases the *last* vftables in the array's order, which is the same
answer while a hop has one vftable and the wrong one as soon as it has two: the
hop of ``V1`` took ``+0x18`` and ``V2`` took ``+0x20``, so ``V1``'s own row kept
no path at all -- the parser printed its ``paths list ... is empty`` warning
about a layout a compiler writes -- and three surfaces named the wrong class on
two rows: the dump's titles, the list's ``Hierarchy`` cell and ``Owner``, the
CSV's ``Owner``, the JSON's ``owner``, the Method Classifier's row and the
comment said ``V1`` at ``+0x18`` and ``V2`` at ``+0x20``, where the array says
``A`` sits at the first and ``B`` -- a class with a vftable of its own -- at the
second.

The rule the round found is the one the array can answer: where a *subobject
starts*.  A virtual base never states its offset, but the bases inside it do --
``A``'s ``mdisp`` is 24 and ``B``'s is 32 -- so the vftables under a hop are the
offsets its contents state, the hop's own is the first of them (a class's first
base starts where the class does), and a hop whose contents state nothing keeps
the first vftable no entry claimed.  ``vi_offsets()`` answers that list, one
offset (or ``None``) per hop; ``fix_offset_final()`` reads it instead of the
arithmetic; ``pci_utils.get_col_bases()`` slices a path at the start of the
subobject it belongs to, so the base inside the hop keeps a row of its own; and
``pci_annotate._subobject_owner()`` names the class at that start, so the comment
and the other five surfaces agree row by row.

The annotation needed one more thing: a class's array is parsed once per vftable,
so each copy of it already carried its own paths, but the comment is written
where no parse result is at hand and ``vi_offsets()`` needs the class's *whole*
list of offsets.  ``RTTIBaseClassArray.col_offs`` is that list, written by
``parse_bca()``.  The fixture builder needed nothing: ``V2 : A, B`` is a
dictionary the builder could already place, which is what made the shape worth
building -- the corpus could not disagree with itself because it had no such
class, and the synthetic image now says what MSVC writes: ``mdisp`` 24 and 32 on
the two inner entries, ``pdisp`` 8 and ``vdisp`` 4 on the two hops.

The shape is pinned in four places: ``tests/test_inheritance.py`` asks
``vi_offsets()`` for the table of the hops (four unit cases, damaged arrays
included) and the seven image tests of ``VI_MULTI_CLASSES`` -- the array itself,
a path for every vftable, the owner of each row, the hierarchy strings, the
class's summary, the dump's lines, and that the parser stays silent;
``tests/test_annotation.py`` asks the comment's words, the two unit cases of the
rule and the fallback when the array cannot be read; ``tests/test_facts.py`` asks
the column and the comment to agree on all four rows.  With the old arithmetic
seven of those tests fail; the fixture-byte test passes before and after it, as
it should -- it reads the image, not the answer.

The numbering: two functions were added (``vi_offsets()``, and
``utils._subobject_start()``, which took the path-slicing out of
``get_col_bases()``), one attribute (``col_offs``), and no literal, so §5's table
stands at **134** literals in **34** values and §10's at **24** rows; twenty-five
citations of ``msvc_rtti.py`` moved with the lines, six of ``pci_annotate.py``
with its docstrings and ten of ``pci_utils.py``, in §2, §5, §6 and
``docs/real-ida-checks.md``; ``tools/bounds_check.py``'s five pins followed
them, ``tools/rows_check.py``'s three, and ``tools/inventory_check.py``'s
``BRANCH_ANSWERS`` eight.  ``docs/real-ida-checks.md``'s row 9.88 gained clause
(g): a real binary with a virtual base that has two vftables, because this
fixture is synthetic as the three before it are.

The numbers: 2545 tests became **2563**; the checks that read the sources see
**4569 calls, 0 wrong**, **1076 templates, 984 countable and all filled, 92 the
walk cannot count** and **279 names over 17 modules, 677 calls, 26 probes, 0
missing**; the package is **6153** statements with none unexecuted and **2512**
branches, of which **24** are half-taken (13 ``database``, 5 ``guard``, 3
``call``, 3 ``ida`` -- the same rows, moved); §10's
rows stand at **24**, §5's **134** literals in **34** values stand, the **141**
rows (**33** cited, **8** probed) stand, the **110** quoted phrases stand, the
model is **122** functions and **615** names, the citation count stands at
**1658** (1084 naming a symbol their module exports, 125 the comment for a
parameter, **449** pointing into code), and the five documents hold **1148**
rows in **109** tables.

Round 278 asked it of a class whose **first base has no vftable**.  ``struct A { };
struct B { virtual void b(); }; struct V2 : A, B { };`` is the smallest C++ that
does it: ``A`` sits where ``V2``'s subobject starts and declares nothing, so
``V2``'s subobject begins with nothing at all and the only vftable in it is
``B``'s, one word in.  Two rows of the dump are wrong when the parser assumes a
vftable where a subobject starts: the virtual base's row -- in ``D : virtual V2``
the row at ``+0x18`` is ``B``'s, and the hop had taken it because round 277 gave
a hop the first vftable its contents *claimed* -- and the row of ``V2`` itself,
whose only vftable is at ``+8``: the column said ``V2: A, B`` and the comment
said ``A at +0x8``, and neither of them said ``B``.

The rule the round found is that a subobject's *start* need not be a vftable.  A
hop's own vftable is the vftable at the smallest ``mdisp`` of its contents, and
it has none when that offset is not one of the class's vftables -- so
``vi_offsets()`` answers ``None`` for the hop and the vftables inside it stay
with the bases that declare them.  The second row needed the other half of the
same idea: one vftable holds every path of the class only while it is the
class's own, at offset 0, because that is where a class's own subobject starts.
``fix_offset_final()`` keeps a path only if the path sits at the offset when the
class's single vftable is somewhere else, and ``get_col_bases()`` slices a path
whenever the row's offset is not 0 -- both rules had been written for ``len(col_offs)``
instead, which cannot see the difference between "one vftable" and "the class's
own vftable".

Nothing needed a new fixture mechanism: ``harness.VI_EMPTY_BASE_CLASSES`` is a
class whose ``vftables`` list has no entry for its first base, which the builder
could already write.  What it lacked was a fixture, and the corpus could not
disagree with itself without one.

The shape is pinned in four places: ``tests/test_inheritance.py`` asks
``vi_offsets()`` for a hop that starts on an empty base and the six image tests
of ``VI_EMPTY_BASE_CLASSES`` -- the two rows and their owners, the paths, the
column, the dump's titles, the bytes of the array, and the other width;
``tests/test_annotation.py`` the comment's words on the hop's row;
``tests/test_facts.py`` the column and the comment on both rows;
``tests/test_utils.py`` the fallback of ``_subobject_start()`` for a path that
names no entry at its offset.  With the old rule nine of those tests fail (the
seven of the fixture, the unit case of ``vi_offsets()`` and the comment's); the
test that reads the bytes of the array passes before and after, as it should.

The numbering: no function was added or removed, one comment and three
functions changed, so ``ACCOUNTED`` lost one entry -- the bound ``2`` of
``len(col_offs) < 2``, which the rule it bounded has replaced -- and §9.4 is one
row shorter; §5's table stands at **133** literals in **34** values, §10's at
**24** rows.  Twenty-two citations of ``msvc_rtti.py`` moved with the lines and
two of ``pci_utils.py``, in §2, §5, §10 and ``docs/real-ida-checks.md``;
``tools/bounds_check.py``'s four pins followed them, ``tools/rows_check.py``'s
three, and ``tools/inventory_check.py``'s ``BRANCH_ANSWERS`` five.
``docs/real-ida-checks.md``'s row 9.88 gained clause (h): a real binary whose
virtual base starts with an empty base, because this fixture is synthetic as the
four before it are.

The numbers: 2563 tests became **2576**; the checks that read the sources see
**4585 calls, 0 wrong**, **1078 templates, 986 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26 probes,
0 missing**; the package is **6159** statements with none
unexecuted and **2516** branches, of which **24** are half-taken (13
``database``, 5 ``guard``, 3 ``call``, 3 ``ida`` -- the same rows, moved); §10's
rows stand at **24**, §5's **133** literals in **34** values stand, the **141**
rows (**33** cited, **8** probed) stand, the **110** quoted phrases stand, the
model is **122** functions and **615** names, the citation count stands at
**1658** (1084 naming a symbol their module exports, 125 the comment for a
parameter, **449** pointing into code), and the five documents hold **1148**
rows in **109** tables.

Round 279 asked it of a **virtual base inside a virtual base**.  ``struct W {
virtual void w(); }; struct V2 : virtual W { virtual void v2(); }; struct D :
virtual V2 { };`` is the smallest C++ that puts one hop inside another:
``V2``'s subobject starts at ``+0x10`` with its own vftable there and its
vbtable behind it, ``W`` sits at ``+0x20``, and the array of ``D`` reads ``D
(0,-1,0) -> V2 (0,8,0) -> W (16,8,0)`` -- two hops, one path, three vftables.
A path is the walk from the class down to a leaf, and it crosses a hop every
time it enters a virtual base, so this one crosses both; until round 279
``fix_offset_final()`` asked the *deepest* hop alone where the vftable of the
path was, and the answer it got -- ``W``'s vftable at ``+0x20`` -- left the
row at ``+0x10``, ``V2``'s own, with no path at all.  That row was named ``D``
on the dump's title, the list's ``Hierarchy`` cell and ``Owner``, the CSV's
``Owner``, the JSON's ``owner``, the method classifier and the comment (``D at
+0x10``), and since an empty list is the one thing the parser knows it cannot
explain, the parse printed "Dispatching class hierarchy paths of the BCA at
0x... for D may be wrong because the paths list for the offset 16 is empty" --
a warning on a layout a compiler writes, which is the whole bug.

The rule the round found is that a path is carried by the vftable of every hop
it crosses, and the second half of the rule is the exception round 277 put in
its place: a hop that *starts* with a plain base of its own hands the vftable
at its offset to that base, because that base states the offset itself and
declares the method -- so only a hop with nothing plain under it, the one
whose subobject starts with itself, keeps the paths of the bases inside it.
``vi_hop_positions()`` is the answer to "which hops does this path cross": it
lists each entry of the path with a hop and the place of that hop in the
array, the same index ``vi_offsets()`` answers for, and ``vi_hop()`` is now
the last of them.  ``fix_offset_final()`` walks that list instead of asking
one hop, ``vi_starts_with_a_base_of_its_own()`` decides the exception from the
array's contents -- the same slice ``vi_offsets()`` reads through
``hop_contents()``, so the two cannot disagree -- and the two functions that
name a row's subobject, ``pci_utils._subobject_start()`` (the slice of the
path the column lists) and ``pci_annotate._subobject_owner()`` (the class the
comment and the list name), take the deepest hop that sits at the row's offset
rather than the deepest hop.

Nothing needed a new fixture mechanism either: ``harness.VI_NESTED_CLASSES``
states where a virtual base sits with the fifth item of the tuple (round 276
added it), and the builder writes the entries inside a hop at the hop's
offset, which is what the array of such a class looks like.  What the fixture
adds is a hop whose contents are *only* a hop.

The shape is pinned in four places, twenty-two tests:
``tests/test_inheritance.py`` asks ``vi_hop_positions()`` for a path with two
hops, a path with one and a path with none, for a hop descriptor of another
array (which is no hop of this one) and for the copy of an entry that is found
by its address, and whether an entry the array does not hold has contents; it
asks ``fix_offset_final()`` for the vftable of either hop, for a vftable that
is neither, and -- the control -- for a hop that starts with a plain base of
its own, which must keep neither; and it holds the six image tests of
``VI_NESTED_CLASSES`` -- the three rows and their owners, the one path on all
three, the column, the dump's titles, the bytes of the array and the other
width; ``tests/test_facts.py`` repeats the column and the comment on all three
rows through the invariants every fixture is held to (four tests);
``tests/test_utils.py`` hands ``_subobject_start()`` an array whose hop list
raises and one that has no hop list at all, both of which still start the row
at the subobject the hop table names; and ``tests/test_annotation.py`` the
same for the comment, on a path whose deepest entry is the base inside the
virtual base -- the one case where the two readings disagree.  With the old
rule seven of those tests fail and five cannot even be run, because the four
answers they ask for (``vi_hop_positions()`` and ``hop_contents()``) do not
exist yet; the test that reads the bytes of the array passes before and after,
as it should.

The numbering: five functions were added (``virtual_bases()``, ``vi_index()``,
``vi_hop_positions()``, ``hop_contents()`` and
``vi_starts_with_a_base_of_its_own()``), ``vi_hop()`` was rewritten on top of
the first two, and ``vi_offsets()`` now reads its contents through
``hop_contents()``; ``ACCOUNTED`` and the §9 tables are unchanged, §5's table
stands at **133** literals in **34** values, §10's at **24** rows.  One
handler became silent: ``_subobject_owner()``'s reading of the hop table falls
back to the entries when the descriptor cannot answer, so the list of round 54
grew by one handler in one function -- **98** handlers in **73** functions,
which ``README.md`` and ``tests/README.md`` state.  §2 gained the row below,
so the five documents hold **1149** rows.  Twenty-nine citations of
``msvc_rtti.py`` moved with the lines, eight of ``pci_annotate.py``, three of
``pci_utils.py`` and five of the test files, in §2, §5, §6, §10 and
``docs/real-ida-checks.md``; ``tools/bounds_check.py``'s five pins followed
them and ``tools/rows_check.py``'s three.  ``docs/real-ida-checks.md``'s row
9.88 gained clause (i): a real binary whose virtual base sits inside a virtual
base, because this fixture is synthetic as the five before it are.

The numbers: 2576 tests became **2598**; the checks that read the sources see
**4619 calls, 0 wrong**, **1080 templates, 988 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26 probes,
0 missing**; the package is **6221** statements with none unexecuted and
**2552** branches, of which **24** are half-taken (13 database, 5 guard, 3
call, 3 ida); §10's rows stand at **24**, §5's **133** literals in **34**
values stand, the **141** rows (**33** cited, **8** probed) stand, the **110**
quoted phrases stand, the model is **122** functions and **615** names, the
citation count stands at **1658** (1084 naming a symbol their module exports,
125 the comment for a parameter, **449** pointing into code), and the five
documents hold **1149** rows in **109** tables.

Round 280 asked it of a **class that declares no virtual method of its own**.
``struct V { virtual void v(); }; struct D : virtual V { };`` puts the vbtable
at 0 and ``V`` at ``+0x8``, so the only vftable the class has -- the one
``V``'s subobject starts with -- is at ``+0x8``, and ``M : D`` is the same
object under a plain base.  ``fix_offset_final()`` read a class's single
vftable as the class's own and asked the array for an entry that states
``+0x8``: no entry does, because a virtual base never states its own offset.
``D -> V`` was refused, so the row at ``+0x8`` kept no path at all: the dump's
title, the list's ``Hierarchy`` cell and ``Owner``, the CSV's ``Owner``, the
JSON's ``owner``, the tree's row and the comment all named ``D``, and the
parse printed its "Dispatching class hierarchy paths" warning.  The row's own
offset was the only sign the answer was a guess.

The rule now: a class's single vftable is not necessarily its own.
``vi_offsets()`` reads the hops' spots from every vftable but 0 -- a class
with no vftable at 0 has nothing to skip, so all of them are candidates -- and
``fix_offset_final()`` falls through to the hops when no entry of the array
states the single vftable's offset, so the hop ``vi_offsets()`` puts there
keeps the path.  ``harness.VI_NO_OWN_VFTABLE_CLASSES`` is the fixture; nine of
the fifteen tests fail without the rule and the parse's warning is gone.

The numbers: 2598 tests became **2613**; the checks that read the sources see
**4646 calls, 0 wrong**, **1081 templates, 989 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26
probes, 0 missing**; the package is **6226** statements with none unexecuted
and **2558** branches, of which **24** are half-taken (13 database, 5 guard,
3 call, 3 ida); §10's rows stand at **24**, §5's **133** literals in **34**
values stand, the **141** rows (**33** cited, **8** probed) stand, the **151**
quoted phrases stand, the model is **122** functions and **615** names, the
citation count stands at **1658** (1084 naming a symbol their module exports,
125 the comment for a parameter, **449** pointing into code), and the five
documents hold **1150** rows in **109** tables.  The ``msvc_rtti.py`` pin of
``tools/bounds_check.py``'s cases 8, 9 and 15, the three of
``tools/rows_check.py`` and the five branch answers of
``tools/inventory_check.py`` followed the twenty lines the fix added.

Round 281 asked it of a **class whose virtual bases hold its only vftables**.
``struct V1 { virtual void v1(); }; struct V2 { virtual void v2(); }; struct D
: virtual V1, virtual V2 { };`` declares no virtual method of its own, so
``D``'s object starts with the vbtable and the two vftables the class has are
the two hops': ``V1``'s at ``+0x8``, ``V2``'s at ``+0x10``.  The rule that a
class's own vftable carries every path of the class asked the *lowest* vftable
offset, which is the class's own only while it has one at 0 -- and here the
lowest is ``V1``'s.  So ``V2``'s path was offered to ``V1``'s vftable too: the
row at ``+0x8`` listed two paths in ``Hierarchy Order`` and read ``V1: V2``, a
base class ``V1`` does not have, in ``Hierarchy``, and the comment, the CSV's
``Owner``, the JSON's ``owner``, the tree's row and the dump's title agreed
with it.

The rule now: the vftable at 0 is the complete object's and carries every
path of the class; a class with none there has no vftable of its own at all,
and the array's hops decide where each path goes.  ``fix_offset_final()`` asks
``col.offset`` rather than the lowest offset, so the vftable of a virtual base
is never taken for the complete object's.

``harness.VI_ONLY_VIRTUAL_VFTABLES_CLASSES`` is the fixture -- the class, both
its bases, and both widths -- and five of the fourteen tests fail without the
rule.

The numbers: 2613 tests became **2627**; the checks that read the sources see
**4661 calls, 0 wrong**, **1082 templates, 990 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26
probes, 0 missing**; the package is **6226** statements with none unexecuted
and **2558** branches, of which **24** are half-taken (13 database, 5 guard,
3 call, 3 ida); §10's rows stand at **24**, §5's **133** literals in **34**
values stand, the **141** rows (**33** cited, **8** probed) stand, the **151**
quoted phrases stand, the model is **122** functions and **615** names, the
citation count stands at **1658** (1084 naming a symbol their module exports,
125 the comment for a parameter, **449** pointing into code), and the five
documents hold **1151** rows in **109** tables.  The five lines the rule
replaced moved every ``msvc_rtti.py`` citation below them by five -- 26 in
``docs/inventory.md``, five in ``docs/ida-9.5-api-check.md``, three in
``docs/real-ida-checks.md``, four in the tests -- and the pins of
``tools/bounds_check.py``, ``tools/rows_check.py`` and
``tools/inventory_check.py`` followed them.

Round 282 asked it of a **plain base that has a virtual base of its own**.
``struct W { virtual void w(); }; struct B1 { virtual void b1(); }; struct B2 :
virtual W { virtual void b2(); }; struct D : B1, B2 { };`` states ``B2`` at
``+0x10`` -- ``B2``'s own vftable sits there -- and ``W`` at ``+0x20``, so
``D`` has three vftables: its own at 0, ``B2``'s at ``+0x10`` and ``W``'s at
``+0x20``.  Only the *leaf* of a path was asked where it sits, and ``B2`` is
the entry in the middle of ``D -> B2 -> W``: the row at ``+0x10`` kept no path
at all, every surface named ``D`` for it -- ``Hierarchy``, ``Owner``, the
CSV, the JSON, the tree and the comment ``D at +0x10`` -- and the parse printed
its "Dispatching class hierarchy paths" warning while the array states exactly
where that vftable is.

The rule now: a base that states its own offset (``pdisp`` -1, ``mdisp`` the
offset of the row) carries the vftable there, whether it is the leaf of the
path or an entry in the middle of it.  A base that states *another* offset
carries nothing, so the fallback to the hop's spot applies only to a leaf that
states no offset of its own -- ``V2 : A, B`` keeps the path of ``B`` off
``V2``'s vftable.

``harness.MI_VIRTUAL_BASE_CLASSES`` is the fixture -- the two bases, the class
and the virtual base, in both widths -- and seven of the fourteen tests fail
without the rule.  The mock repeats the vbptr displacement ``B2`` states for
itself; a real ``D`` reaches ``W`` through the vbptr at ``+0x18``, and row
9.88's clause (l) asks for the real triple.

The numbers: 2627 tests became **2641**; the checks that read the sources see
**4681 calls, 0 wrong**, **1083 templates, 991 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26
probes, 0 missing**; the package is **6229** statements with none unexecuted
and **2562** branches, of which **24** are half-taken (13 database, 5 guard,
3 call, 3 ida); §5's **133** literals in **34** values stand, the **142** rows
(**33** cited, **8** probed) are one more than last round's, the **151**
sentences stand at **107** quoted whole and **10** skeletons, the three lists
cite **102** lines -- **87** of them this repository's and 15 the SDK's, none
that does not hold what its row says -- and the five documents hold **1153**
rows in **109** tables.  The thirteen lines the rule
added moved every ``msvc_rtti.py`` citation below them by thirteen -- 26 in
``docs/inventory.md``, five in ``docs/ida-9.5-api-check.md``, three in
``docs/real-ida-checks.md``, six in the tests -- and the pins of
``tools/bounds_check.py``, ``tools/rows_check.py`` and
``tools/inventory_check.py`` followed them.
Round 283 asked it of a class with a **virtual base and plain ones at once**.
``struct V { virtual void v(); }; struct B1 { virtual void b1(); }; struct B2 {
virtual void b2(); }; struct D : virtual V, B1, B2 { };`` lays the plain bases
out first -- ``B1``'s subobject takes the vftable at 0 and ``B2``'s its own at
``+0x8`` -- and the virtual base last, at ``+0x10``, while its entry of the
array comes first, as a hop.  The rule that a path crossing no hop stays on its
own subobject's vftable was answered *before* the rule that the vftable at 0 is
the complete object's, so ``B2``'s path never reached the row at 0: the list's
``Hierarchy`` cell of the class's own row read ``D: V, B1``, ``Hierarchy
Order`` listed two paths where the array states three, and the dump's
hierarchy line agreed with both.

The rule now: the complete-object row is asked first, and only a class that has
a virtual base has one -- without a virtual base each path is on the vftable of
its own subobject, which is what ``D : L, R`` (a diamond of plain bases) keeps.
The ``M : B1, virtual V1`` case of ``TestAVirtualBase`` had pinned the old
answer, ``M: V1``; it is ``M: B1, V1`` now, and that one line is the defect in
its smallest form.

``harness.VI_AND_PLAIN_CLASSES`` is the fixture -- a virtual base and two plain
ones, in both widths -- and six of the twenty-one tests fail without the rule.

The numbers: 2641 tests became **2653**; the checks that read the sources see
**4701 calls, 0 wrong**, **1084 templates, 992 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26
probes, 0 missing**; the package is **6229** statements with none unexecuted
and **2562** branches, of which **24** are half-taken (13 database, 5 guard,
3 call, 3 ida); §5's **133** literals in **34** values stand, the **143** rows
(**33** cited, **8** probed) are one more than last round's, the **151**
sentences stand at **107** quoted whole and **10** skeletons, the three lists
cite **102** lines -- **87** of them this repository's and 15 the SDK's -- and
the five documents hold **1155** rows in **109** tables.  The rule moved no
line: it is the same seven lines of comment and the same two of code, so no
citation below it moved.
Round 284 looked at the **model** instead of the code.  ``struct W { virtual void
w(); }; struct B1 : virtual W { virtual void b1(); }; struct B2 : virtual W {
virtual void b2(); }; struct D : B1, B2 { };`` is the commonest shape virtual
inheritance is used for, and ``W`` is *one* subobject of ``D``: MSVC writes
``D, B1, W, B2`` into the array of ``D``.  ``fakepe`` expanded each base's own
hierarchy, so it wrote ``W`` twice, the second time at an offset no vftable of
``D`` sits at -- and every round that asked what a virtual base does in a class
with several vftables had to fake the array by leaving the base out of one of
the two classes.

The walk is now read as a tree, the first entry of each virtual base is kept,
the count of what each entry contains is recomputed and the tree is flattened
again: ``numContainedBases`` is what the parser unwinds a path with, so a count
left one too high would put the next base of the class inside the previous one.
The dropping is per class, so ``B1`` and ``B2`` keep their own ``W``.

``harness.VI_SHARED_CLASSES`` is the fixture, and five of its seven tests fail
without the model change.  Nothing in the package moved this round, so every
citation and every pin of the code's lines stayed where it was.

The numbers: 2653 tests became **2664**; the checks that read the sources see
**4717 calls, 0 wrong**, **1085 templates, 993 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26
probes, 0 missing**; the package is **6229** statements with none unexecuted
and **2562** branches, of which **24** are half-taken (13 database, 5 guard,
3 call, 3 ida); §5's **133** literals in **34** values stand, the **144** rows
(**33** cited, **8** probed) are one more than last round's, the **151**
sentences stand at **107** quoted whole and **10** skeletons, the three lists
cite **102** lines -- **87** of them this repository's and 15 the SDK's -- and
the five documents hold **1157** rows in **109** tables.

Round 285 asked what a **base class array whose counts disagree** does.  The
``numContainedBases`` of every entry is what the unwind of ``parse_bca()``
closes a path with, and it kept one counter per *count*, in a dictionary keyed
by the number itself.  An array MSVC writes never collides -- a base's count is
one more than the sum of the counts of the bases it contains, so it is strictly
larger than each of them -- but an array that was patched, half relocated or
mis-read gives an ancestor and one of its bases the same count, and then
popping the base deleted the ancestor's counter with it: the update of the new
tail raised ``KeyError``, ``parse_bca()`` is a generator that the parse runs
under a single ``except``, and *every* vftable of that class came back with no
paths at all.  The three rows of ``D`` read ``D`` with an empty hierarchy, and
the only word about it was ``parsing the class hierarchy of D at 0x1400032b0
failed (1)`` -- the string of the ``KeyError``, which names neither the array
nor the count.

The counters belong to the entries now: ``processed`` is one list in step with
``curr_path``.  An entry that the array gives more entries than its own count
claims is a contradiction no MSVC array holds, so it is said once per array
with the entry, its count and the consequence; a count that is too large, or
zero for the class itself, closes a path early or late without contradicting
the walk, and the paths are read from the array as it stands.

``fakepe``'s ``bad_counts`` writes the patched counts into an image --
``harness.VI_SHARED_CLASSES`` with ``D``'s count put to ``1`` is the smallest
form, three vftables of one class -- and three of the six tests of
``TestAnArrayWhoseCountsDisagree`` fail without the list, at both widths.  The
line that used to say the unwind could meet a damaged array now says the pop is
always owed (§10), which is what the counters per entry made true.

The numbers: 2664 tests became **2670**; the checks that read the sources see
**4732 calls, 0 wrong**, **1086 templates, 994 countable and all filled, 92
the walk cannot count** and **279 names over 17 modules, 677 calls, 26
probes, 0 missing**; the package is **6234** statements with none unexecuted
and **2566** branches, of which **24** are half-taken (12 database, 6 guard,
3 call, 3 ida); §5's **133** literals in **34** values stand, the **145** rows
(**33** cited, **8** probed) are one more than last round's, the **152**
sentences stand at **108** quoted whole and **10** skeletons, the three lists
cite **102** lines -- **87** of them this repository's and 15 the SDK's -- and
the five documents hold **1159** rows in **109** tables.  The lines the round
added in the middle of ``msvc_rtti.py`` moved every citation below them -- 29
in ``docs/inventory.md``, five in ``docs/ida-9.5-api-check.md``, three in
``docs/real-ida-checks.md`` -- and the pins of ``tools/bounds_check.py``,
``tools/rows_check.py`` and ``tools/inventory_check.py`` followed them.

## 8. What the gate now holds

Round 250 counted what "in nothing" was made of, and found that one of the four
words that stood there -- "the model's own database" -- was not a thing any tool
could check.

The 137 names nothing settles are nine kinds of thing, and `nothing_kinds()`
decides each from the model's own syntax tree rather than from its spelling:
**37** private names, **26** `MOCK_` knobs, **25** records the tests read back,
**20** members of the model's own classes, **12** constants, **10** protocol
methods, **6** functions, **1** module of the model (`structstore` itself), and
**no class of its own**.  A name no rule claims prints as `NOT ACCOUNTED FOR`
and the line says **0**; that is the whole point of the exercise, because the
sentence it replaces could not be wrong -- nothing measured it.

Two other answers came out of the same walk.  The first is round 248's own
leftover: `ida_compat`'s `get_action_label` was noted as needing "a decision
(mock vs. real shape)".  It does not need one.  The header's ``bool
get_action_label(qstring *label, const char *name)`` (``kernwin.hpp:6240``) is
the call *before* the typemap, the SDK's own ``%apply qstring *result { qstring
*label }`` (``swig/kernwin.i:14``) is what turns the out parameter into a
result, and `pyclassinformer/ida_compat.py:744` has said so, with both citations,
since round 109.  The mock's one-argument form is the Python form; the two are
the same call.  The second: what the *package* shares with the 137, read one leaf at a time,
is two names -- `checked` and `selected`, which `pci_config_form.py` sets on the
form's controls.  Those are not the model's invention: they are the attributes of
a control in ``pywraps/py_kernwin_askform.py``, and round 163 compared the SDK's
control classes with the mock's step by step.  Every other name in the 137 is
one only `tests/` ever reads.

The numbers: 2274 tests became **2278**; the checks that read the sources see
**4037 calls, 0 wrong** and **945 templates, 857 countable and all filled, 88
the walk cannot count**; the citations are **1581** (**1060** a
symbol, **125** the parameter's comment, **396** into code), all
resolved.  Nothing in the package changed, so **6032 / 0** statements,
**2446 / 51** branches, **99%** coverage, **134 literals in 34 values**, the
**141** rows (**32** cited), the **151** sentences, §6's **8** open doubts and
the inventory's **125** of **125** all stand, and the four lists still read
**8** / **25** / **9** / **174**.  The SDK comparison now prints twenty summary
lines rather than nineteen, the twentieth being the composition above.

Round 251 asked the same four questions a third time, of the code rather than of
the lists, and found one answer that had been written down wrong.  The
deprecation check held: a scan of every `IDA_DEPRECATED` note in the 9.5 headers
finds **8** of the 88 called names, the same eight the `calls` check names, each
of them a fallback that no 9.5 path reaches, and in all eight the replacement the
code prefers is the first one the header's note gives.  The 90 `surface` names
were put to `api_contents.brief` as well and none of them is in it (§13).  What
did not hold was a number: the comment above `python_deprecations()` said the
Python layer rewrites **125** names, while §4.180 of the API check and the line
the check prints both said the table is **134** names (123 renames, 5 classes, 6
overloads) -- and nothing read the comment, because its sentence is wrapped over
two comment lines, so a grep for the phrase does not even find it.  It had said
125 since the round that wrote it.  `sdk_check.py` now has `check_pinned_table`,
which reads all three places and refuses when they disagree, `counts` runs it,
and seven tests hold it (`TestTheCountWrittenInThreePlaces`): the sentence being
wrapped is one of them.

The numbers: 2278 tests became **2285**; the checks that read the sources see
**4052 calls, 0 wrong** and **951 templates, 863 countable and all filled, 88
the walk cannot count**; the citations, the statements and branches, the
coverage, the 141 rows, §6's doubts and §13's 174 all stand as they were, because
nothing in the package changed -- this round's edits are `tools/sdk_check.py`
and its tests.

Round 252 asked the same question of the one part of this file that is a person's
account rather than a walk's output: **what each round added**, which every
paragraph after §7 states in words and which the `tests` column of the table
above measured.  Nothing had compared the two, and two of them did not agree.
Round 189's paragraph said *nineteen* and listed four of the six tests it added
in `tests/test_ida_probes.py`; the column grew by **21** (1750 -> 1771).  Round
193's said *ten*; the column grew by **11**, because the round added twelve tests
and **removed** one -- the old claim that a callback handed a list reads its first
row, which is what the round disproved -- and the list left out two of the five in
`tests/test_ui.py`.  The column was the right number, and it was measured: the
suite at the six commits around them (rounds 188, 189, 190, 192, 193, 194) is
1750, 1771, 1791, 1825, 1836 and 1838, counted from each commit's own tree.

Both sentences are corrected, and `inventory_check.py check` now reads them:
`tests_by_round()` takes the table's row, `round_claims()` takes the sentences
-- a round's name followed by a spelled number ("Round N's <count>") and the
other way round ("the <count> tests of round N") are the two shapes the prose
uses -- and `check_round_claims()` refuses a number that is not the growth.  Nine rounds state their count in a shape the check reads, and it says
so, and refuses, when fewer than eight do: a paragraph reworded out of the check
is a round nothing compares, which is how the two of them stayed wrong.

The numbers: 2285 tests became **2295**; the checks that read the sources see
**4067 calls, 0 wrong** and **959 templates, 871 countable and all filled, 88 the
walk cannot count**; the citations, statements, branches, coverage, the 141 rows,
§6's doubts and §13's 174 stand, because the package did not change -- this
round's edits are `tools/inventory_check.py`, its tests and these two paragraphs.

Round 253 finished the job in the one place it had been left: the two claims of
this file that a machine could check and no machine checked.  §11 says the walk
above it "on this tree prints three names" -- `OnGetEA`, `_count` and `update` --
and that walk was a heredoc nobody had run since round 194; it is
`duplicate_bodies()` now, run by `check`, with the three names held in
`DUPLICATES_NAMED`, so a fourth function written twice is red in both directions
(a name the paragraph keeps after the code has one copy again is red too).  §13's
two tables -- the five ways the SDK names a name the model has, and the nine kinds
of thing "in nothing" is made of -- were hand-written copies of two printed lines;
`check_contents_tables()` reads both, matches each row to a kind by the words the
line prints, and refuses a count the line does not print or a row that is no
longer there.

Neither had drifted: the walk still prints the three names, and all fourteen rows
of §13 still quote their lines.  That is the point of writing them down as
checks rather than as findings -- the numbers were right, and nothing would have
said otherwise.

The numbers: 2295 tests became **2307**; the checks that read the sources see
**4102 calls, 0 wrong** and **970 templates, 882 countable and all filled, 88 the
walk cannot count**; the citations, statements, branches, coverage, the 141 rows,
§6's doubts, §13's 174 and the nine kinds stand, because the package did not
change -- this round's edits are the two tools, their tests and this file.

Round 254's eight are the tests of the second copy: the same walk's numbers were
written in two documents, and only one of them was read by anything.
`docs/ida-9.5-api-check.md` item 69 holds the `sentences:` header line verbatim
and a test compares the two, so that copy cannot drift; `README.md` said the same
thing in its own words -- "the **112** `print()`/`msg()` sentences ... 78 before,
**89 now** ... twelve of them are format skeletons ... two need a crafted binary"
-- and no check read it.  Round 119 wrote that sentence and round 254 found it
still there, 39 sentences later: the walk says 152 sentences in 15 files, 108
quoted whole, 27 partly and 17 with no twelve letters in a test, **ten** of them
skeletons, not twelve.  The sentence is rewritten in a shape `sentences.py`
reads -- "it states the numbers: **N** sentences in **N** files, ..." -- and
`check_readme()` compares its six numbers with the walk's on every `--check`,
with a reworded sentence a refusal rather than a silence, so the front page
cannot become the oldest copy again.  The numbers: 2307 tests became **2315**;
nothing in the package changed, so the statements, branches, coverage, the 1581
citations, the 141 rows, §6's eight doubts, §13's 174 and the inventory's 125 of
125 stand; the checks that read the sources now see **4118 calls, 0 wrong** and
**973 templates, 883 countable and all filled, 90 the walk cannot count**, the
last two blind spots being the two messages that compare README's numbers with
the walk's.

Round 255 read the four lists against the code instead of against themselves.
The question the file asks over and over is "what is not known yet", the answer
is §1, §5, §6 and §13, and until this round the only thing a machine read about
the first three was that each row's *finding* was answered -- the **line** in
the row was a person's, and the code had moved under ten of them.  §5's
`get_vtbl_methods()` of `pci_utils` was cited at `pci_utils.py:267` and is defined
at `:279`, its `get_strlit()` at `:484` for `:518` and its `get_strlen()` at `:524`
for `:558`
-- a module that grew under its own citations -- and `mc_tree.MAX_FOLDER_NAME`
was cited at the line that *compares* with it rather than the line that gives it
240; §1's `has_rtti = False` was cited at `msvc_rtti.py:1807`, which is `LIBLIB = 1`
(the line is `:1669`), and its `SymbolVftable` docstring at a range that had slipped
above the class; §5's `sanitize_name()` range ended eleven lines past the end of
the function, its export-version row cited `remember_export()` at `pci_config.py:270` when
the function is at `:302` and cited a docstring as "the warning that names the
version" (`:241`, the warning is at `:291-293`), and its dark-mode row cited the
channel unpacking as the threshold (`qtutils.py:296` for `:298`).

`check_citations()` is the walk: 102 citations over the three tables, 87 of them
this repository's and 15 the SDK's, each asked four questions -- is the file one
of this repository's (an SDK header is `tools/sdk_check.py`'s line to read), is
the line a line of it and not blank, is it inside the definition of the name the
row writes beside the citation, and, in §5, does the line still hold the number
the row is about.  The shape those rows mostly write -- a backticked line number
with no file name before it -- is 133 of the citations in §1, §5 and §6, and is
the one `tests/test_docs.py` skips, because it reads the citations that name
their file; a citation that has drifted is worse than none, and a citation
nothing reads is already drifting.  `inventory_check.py lists` is the
same reading as one screen: the rows of §1, §5 and §6, the eight open doubts of
§6 with their probes, the arithmetic of §13 (78 + 90 + 6 = 174, and the three
add up), and the citations.

The numbers: 2315 tests became **2327**; nothing in the package changed, so the
statements, branches, coverage, the 141 rows, §13's 174 and the inventory's 125
of 125 stand; the citations are **1582**, one more than last round because the
new test asks the SDK's own `get_chooser_rows()` line; the checks that read the
sources now see
**4156 calls, 0 wrong** and **986 templates, 896 countable and all filled, 90
the walk cannot count**, because this round's tests and their sentences are
source too.

Round 256 read the five documents for the one thing every reader sees and no
test could: whether the tables are tables.  A markdown table is a header row, the
`| --- |` line under it, and rows as wide as that header; take one away and what
is left is not a table that looks wrong, it is text with pipes in it, because the
table ends at the first line that is not a row.  Twenty-five rows and tables in
four of the five documents were not (the README had none), in six shapes: a blank
line in the middle of a table, which ends it -- four tables, §2 and §5 of this
file, the summary and the calls of the API document -- four rows an edit had
wrapped over more than one line, among them the `literals` row of §9, two rows of
`docs/real-ida-checks.md` whose last cell was cut off mid-sentence (9.85 and
9.86, which had lost their closing pipe and the end of their answer), thirteen
rows with a `|` inside a cell without its backslash (nine of them a description in
`tests/README.md` split in two, one of them `` `func_t.flags |= …` ``, which had
put the verdict of that row in a column of its own), a header with one column more
than its delimiter, and two rows of `tests/README.md` wrapped over four lines.
None of them was a wrong number: every one was a reader seeing something the
author did not write, in a document the suite reads word by word and never
rendered.

`tools/tables_check.py` is the walk, with four rules -- a row begins and ends with
a pipe, a table begins with a header and its delimiter and the two are as wide as
each other, every row is as wide as that header, and every fence is closed and
none is opened inside a table -- and `tests/test_tables_check.py` holds each of
them against a stand-in, on a document whose one table is broken one way per test.

`tools/whitespace_check.py` reads the other half of the same question -- a table
is a shape a reader sees, and the end of a line is a shape no reader sees at
all.  Its rules are the four ends a format gives a meaning to: in markdown
exactly two trailing spaces are a line break (and a single one is a typo), no
line of anything else ends in whitespace, no `.py` line holds a tab, no file
carries a carriage return, and every file ends in one newline -- and a file that
is not text, a picture or an icon, has no lines in it and is not asked.  Round
259 found ten ends nothing had looked at: seven lines that stopped in a space no
format gives a meaning to (four in the README, two in the block of the API
document that quotes `sdk_check`'s lines verbatim, one in a test), a JSON file
written throughout with carriage returns, a module that ended in a blank line,
and the licence, which stopped without a newline.  Two of the seven were the
tool's own words: `calls: ... 0 unknown: ` and `signatures: ... 0 nowhere: `
printed a colon and a space in front of nothing, and the document had copied it.

`tools/encoding_check.py` reads the bytes a line is made of.  Python's `open()`
decodes with the machine's default -- cp1252 on a Windows install, UTF-8 on most
others -- so a fixture that is ASCII passes everywhere, and the first non-ASCII
character in one is a `UnicodeDecodeError` on the machine that is not the one it
was written on.  It walks the syntax tree rather than the text, so a call that
wraps over three lines or writes its mode as a keyword is read like any other,
and it asks every `open()` in a text mode, every `Path.read_text()` and
`Path.write_text()`, to name its `encoding=`; a binary mode is not text and is
not asked, and neither is `os.open()`, which answers a file descriptor.  Round
260 found **56** text calls that left it to the machine, every one of them in
`tests/` and none in the package or the tools -- twenty-eight in `test_sdk_check`,
six each in `test_port` and `test_sentences_tool`, five in `test_utils`, four in
`test_silent_handlers`, two each in `test_apidocs`, `test_facts` and
`test_hygiene`, and one in `test_qtutils` -- and all 56 name `utf-8` now.

`tools/timeout_check.py` reads what a call can do.  A child process that never
ends looks like nothing from the outside: CI sits there until its own limit and
the walk sits there too -- and "the test did not notice the mutation" and "the
test is still running" are opposite facts, so the answer the walk would have
printed is the one thing a gate may never guess.  It asks every spawn to name
`timeout=`, refuses `os.system` and `os.popen` because no bound can reach a
command handed to a shell, and refuses `input` because CI has no terminal.
Round 261 found two spawns without a bound: the walk's own -- the one that runs
a mutated copy of this suite, once per case, which is the spawn that would have
hung it -- and a `git` call in `tests/test_hygiene.py`.  Both name one now, and
`_run` answers **hung** for a case whose tests do not finish, which `run`,
`edges` and `sites` read as a disagreement rather than as a kill.

Indenting the forty rows of §4.30's list to make it whole found the other half of
this round's question: `check_arguments()` in `tools/sdk_check.py` read the lines
of that list that began at column 0, the header was indented with the item it is
in and the rows were not, and once they were the check saw **57** parameters go
from "on the list" to "not" -- a reader that reads one indentation and a
document that writes another.  It strips the indent now.  And the sentence in
`tests/README.md` that says how many files need no bootstrap said **fourteen**
and named twelve: the names were compared and the count was not.  It says
thirteen, and `tests/test_docs.py` compares the word with the names.

The numbers: 2327 tests became **2341**; nothing in the package changed, so the
statements, branches, coverage, the citations, the 141 rows, §6's eight doubts,
§13's 174 and the inventory's 125 of 125 stand; the checks that read the sources
now see **4183 calls, 0 wrong** and **995 templates, 905 countable and all
filled, 90 the walk cannot count**, because this round's tool and its tests are
source too.

Round 249 asked the fourth source a second question: the SDK's own `swig/*.i`
says which C++ `qvector` each Python vector class is, and a name the headers
never spell out arrives in the list that way.

`chooser_row_info_vec_t` is a `typedef qvector<chooser_row_info_t>`
(`kernwin.hpp:3398`) and `kernwin.i:87` instantiates it under that same name;
`udt_type_data_t` derives from `udtmembervec_t` (`typeinf.hpp:5600`), which *is*
`qvector<udm_t>` (`typeinf.hpp:5598`), and `typeinf.i:378` exposes that
instantiation as `udtmembervec_template_t`.  The chain is three of the SDK's own
files, and it settles four more names: the model's `__len__`, `__getitem__` and
`append` on a `udt_type_data_t`, and `__iter__` on the chooser's row vector --
**37** of the 174 now, **137** in nothing.  `__iter__` is the one member no list
spells out, and the row says so instead of pretending: a class with
`__getitem__` is what Python iterates by index, and that is what the model does.

Two sentences were wrong, and one of them was the tool's own.  Round 248's row
for `udt_type_data_t.append` ended "the SDK's `udt_type_data_t` is a `qvector`
typedef and exports `add_member()`, no `append`" -- the second half is false:
`udtmembervec_template_t.append` is `api_contents.brief:17345`, and the model
writes its own method because *its* class is plain Python, not because the SDK
lacks one.  And a settlement sentence was being *appended* to a reason it
sometimes contradicted: `chooser_row_info_vec_t.clear` said "the SDK documents
this name, for another class of that module" while the citation next to it
named that very class.  A row the SDK's own list settles now says what settled
it and then what leaves it on the list -- the missing signature -- and the six
new tests in `tests/test_sdk_check.py` hold the chain, the iteration, the
member the instantiation does not list, and the replaced sentence.

The numbers: 2268 tests became **2274**; the two checks that read the sources
now see **4031 calls, 0 wrong** and **940 templates, 852 countable and all
filled, 88 the walk cannot count**; the citations the new sentences add are
**1578** (**1059** a symbol, **125** the parameter's comment, **394** into
code), all resolved.  Nothing in the package changed, so **6032 / 0**
statements, **2446 / 51** branches, **99%** coverage, **134 literals in 34
values**, the **141** rows (**32** cited), the **151** sentences, §6's **8**
open doubts and the inventory's **125** of **125** all stand, and the four lists
still read **8** / **25** / **9** / **174** -- the *unknown* list is where the
round's work is, and it is the table below that moved, not its size.

Round 248 asked the unknown list one question no check had asked: which of the
174 names the SDK's own list of its Python API already has.

The three checks behind `unknowns` read the headers, `pywraps/` and the Python
layer, and a name SWIG generates is in none of the three -- `UI_Hooks.hook()`,
the `qvector` template's `size()`, the `dirtree_t` methods a private class of
the model implements.  All of them are in
`plugins/idapython/api_contents.brief` (18247 lines of `module`,
`module.name` and `module.Class.name`), which gives the name and the class it is
on and no signature.  Round 248 reads it, and it names **33** of the 174:
**22** on the class the model has it in, **9** on the public base a private
class implements (`_StdDirtree(dirtree_t)`), **1** on another class of the
module and not on that base (`_StdDirtree.get_name()`, which the SDK has on
`dirspec_t`), and **1** the SDK's own code iterates -- `swig/typeinf.i:477`
iterates the `udt_type_data_t` the package iterates, which is the evidence that
the model's `__iter__` is the SDK's answer.  The other **141** are in nothing:
the model's own helpers, records, knobs and database.  A settled name is still
not compared *by signature* -- that is what the list is for -- but each row now
says which of the four it is, with the line that says it.

Two of the sentences a row could carry were false, and both are the kind a
reader would not catch. "A Python protocol method, which the SDK does not
document" was wrong for 22 of the 36: the API contents lists those names on
those classes and states no signature, which is the true sentence.  "A member
of a private class of the model, `_StdDirtree`" named that class on every
private one, because round 223 wrote one example down and the tool repeated it.

Two more things came out of the round, and neither is the list.  The first is
the names the package asks for by *string*: `getattr()` of an imported `ida_*`
module is a name no walk of attribute access sees, so a name the model does not
define would take the fallback forever in silence.  There are 29 static ones and
ten built ones, and `tests/test_the_names_read_by_string.py` asks the model for
every static name (all 29 are there), holds the built ones to the four shapes
that are the plugin's own, and runs the obsolete spellings from both ends --
`chcol("INODENAME")` answers 0x400000 in the model as on IDA, because the Python
layer re-exports `OBSOLETE_CHCOL_INODENAME` under the historical name
(pywraps/py_kernwin_choose.py:452).  The second is this repository's own
comment: the `sdk` job said "the eleven checks and the 15 summary lines", and
the tool has had twelve checks and eighteen lines for some rounds -- nobody read
it, so the numbers are gone from the comment rather than corrected in it.  The
third leg of the audit -- what is missing or unimplemented -- found nothing to
write: two bodies are a bare `pass`, `unlink_inode` and `OnRefresh`, and both
are the SDK's own empty bodies, cited when round 163 settled them; and the
sixteen parameters no body reads are the callbacks IDA calls with an argument
this plugin need not use, and the members of the class that stands in for a
vftable with no RTTI, which keeps the real class's surface on purpose.

The numbers: 2252 tests became **2268**; nothing in the package changed, so
**6032 / 0** statements, **2446 / 51** branches, **99%** coverage, **134
literals in 34 values**, the **141** rows (**32** cited), the **151** sentences,
§6's **8** open doubts and the inventory's **125** of **125** all stand, and the
four lists still read **8** / **25** / **9** / **174**.  The citations the new
sentences add are into the SDK's own files, and every one of them resolves.  The
walks read the new check and the two tests that hold it: **4012 calls, 0
wrong**, **934 templates, 847 countable and all filled, 87 the walk cannot
count**, and **278 names over 17 modules, 662 calls, 26 probes, 0 missing**.

Round 247 ran the three red runs of `tests.yml` down, and both of item 147's
were reproducible at their own commit -- one exactly as its failing step names
it, the other one step over.

The job history says which step and which commit (`gh api
.../actions/runs/<id>/jobs`); the logs cannot be read here, so the reproduction
is a clone at each commit and the runner itself.  At `bfecdcf` (round 210, two
pull-request runs) the file order is 1947 tests and green, and `--shuffle` is
1947 tests with one failure: `test_port_file_checks` compared the *identity* of
`pci_port.is_a_version` and `pci_config.is_a_version`, and a test earlier in the
order had reloaded the module that reads the port files, so the alias still
named the previous function object.  That is item 147's shape, a second time,
and round 210 fixed it in the test (the source the two names share, and the
answer each of them gives, both survive a reload).  At `f459919` (round 195, a
push run) the file order is 1845 tests and green four times over, and the red is
the shuffled order: seed 11 fails
`test_row_9_92_says_it_when_one_of_the_two_forms_raises`, which read *2 row(s)*
where it had put one, because row 9.37's test left its `Functions` chooser in
the model's registry and `get_chooser_obj()` answers the first window whose title
matches (kernwin.hpp:7438) -- the leak the round's own last commit parks with
`the_functions_window()`.

Which step carried the second red is not settled, and is written down as
unattributed rather than guessed: the runners saw *the suite*, this sandbox
reproduces the shuffled order, the job's log is unreachable from here and CI is
Python 3.12 where this sandbox is 3.11.2.

One change came out of it that is not a paragraph.  A shuffled run that fails
now names its seed at the *end* of its output, where a CI log is read, and not
only before the dots (`say_the_order()` in `tests/run_tests.py`, held by
`tests/test_workflows.TestTheOrderOfTheSuite`).  The seed is the whole of what
reproduces such a red -- 11, in the round-195 case -- and the line that says so
used to be printed once, a thousand dots before the failure it belongs to.

The numbers: 2251 tests became **2252**; nothing in the package changed, so
**6032 / 0** statements, **2446 / 51** branches, **99%** coverage, **134
literals in 34 values**, the **1500** citations, the **141** rows (**32**
cited), the **151** sentences, §6's **8** open doubts and the inventory's
**125** of **125** all stand.  The walks read the runner's one new function and
the test that holds it: **3983 calls, 0 wrong** and **916 templates, 829
countable and all filled, 87 the walk cannot count**.

Round 246 asked the four lists of item 164 of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md) of the code again, and
the answer was not in the rows: it was in the citations under them.

Five citations in the document pointed at the wrong line, and every one of them
was inside a line that exists and is not blank -- which is exactly what round
192's gate checks, so the gate said green while a reader who went there found a
comment or the tail of the function before.  Section 1 named `OnInsertLine()` at
`mc_tree.py:479`, `OnDeleteLine()` at `:503`, `OnEditLine()` at `:490` and
`OnRefresh()` at `:522`, and the four definitions are at 473, 486, 494 and 526
(the same methods, cited correctly by §9 and §10 of this file -- one document,
two answers); the stand-in's nine properties were given as `:1699-1737` and the
block is `:1705-1740`.  The API document cited a chooser's `OnClose()` at
`pci_chooser.py:407` (410), the three tree callbacks at one line,
`mc_tree.py:460`, which is a line of `OnGetLine()` (the three are 473, 486 and
494), `_type_exists()` at `:1055` (1094), the two reads of
`_existing_struct_matches()` at `:1057` and `:1064` (1114 and 1125), the three
behind `get_struct_tid()` at `:1293` (1345, 1351, 1359), the key
`ensure_registered()` caches on at `:1001` (1000), the hierarchy descriptor's own
read at `:1119` (1120), and the `create_udt()` the type system answers at
`ida_compat.py:1000`, which is the *legacy* backend (1045).

What holds the second half of round 192's rule now is
`tests/test_docs.TestTheLinesTheDocsCite`: a backtick-quoted function name
immediately followed by its own `(`file.py:N`)` citation must point at a line
the definition of that name occupies -- its `def`, its decorators, or its body.  The
walk reads every document, every tool and every test, and a mutation proves it
still sees one: `OnRefresh()` put back at `:522` fails with
"names OnRefresh() at mc_tree.py:532, and OnRefresh() is at 526-534".  The form
the rule cannot settle (three names and one citation, or a name and a citation
with a sentence between them) was read by hand this round, and the six it found
are fixed.

The other half was the list itself.  §9.1 counts the twelve bodies that do
nothing, and §1 explained eleven of them: `pci_chooser_t.OnInit()` was in the
tool's table and in neither the table nor the paragraph, because it answers
`True` rather than `pass` and the prose was about `pass`.  It is a row now.  The
eighth row is `RTTIStruc.get_members()`, the package's one `raise
NotImplementedError`: a body with no implementation of its own is the same
question, and the answer for it is that every structure that inherits the base
implements the layout, with `tests/test_rtti.py` naming the sixth.  Two tests
hold the sync in both directions: every name of §9.1 must appear in §1, and every
`raise NotImplementedError` of the package must be answered there.

The four lists now read **8** not implemented, **25** hard-coded, **9** doubtful
(**8** open, each with a probe) and **174** unknown -- item 164's table and
`tests/test_docs.TestTheFourLists` agree on all four.  §5 did not move
(`bounds_check` walks its 25 numbers and 13 edges against the code), §6 did not
move (its eight open rows still need a live IDA), and the SDK comparison still
prints the same 174 names with a reason each.

The two red `--shuffle` runs of item 147 of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md) stayed open, and the
order was asked again this round: seeds 1, 2, 3 and 4 of the 2251 tests are
green, as are seeds 245 and 9 of round 245 -- six shuffled orders over two
rounds, no red.  That is evidence and not a fix, which is what item 147 says.

The numbers: 2248 tests became **2251**; nothing in the package changed, so
**6032 / 0** statements, **2446 / 51** branches, **99%** coverage, **134
literals in 34 values**, the **1498** citations, the **141** rows (**32**
cited), the **151** sentences, §6's **8** open doubts and the inventory's
**125** of **125** all stand.  The walks read the three new tests: **3982
calls, 0 wrong** and **915 templates, 828 countable and all filled, 87 the walk
cannot count**.

Round 245 asked a gate to prove itself, and it could not: the step that was
supposed to catch an unclosed file was never able to fail.

Item 147 of `docs/ida-9.5-api-check.md` records the workflow's "no unclosed
file" step as having failed once on the round-193 commit, on Python 3.12, and
passed on a rerun.  The workflow's own history says otherwise -- readable where
the logs are not, through `gh api .../actions/runs/<id>/jobs`: 188 runs, three of
them red, two at *the suite in another order* (both on one commit) and one at
*the suite*, and the "no unclosed file" step in none of them.  And the command
cannot fail that way at all.  `python3 -W error::ResourceWarning -c
"open('/etc/hostname')"` prints `Exception ignored in: <function ...>` and
`ResourceWarning: unclosed file <_io.TextIOWrapper ...>` and exits **0**: a handle
nobody closed is collected in a `__del__`, a warning raised there is reported
through `sys.unraisablehook`, and `-W error` never reaches it.  Round 181 fixed
seventy-two handles with that command as the gate, and the gate would have said
green for every one of them.

What fails now is the runner.  `tests/run_tests.py` runs the suite inside
`warnings.catch_warnings(record=True)` with `simplefilter("always")` and a
`gc.collect()` at the end, and `main()` returns 1 when anything was recorded,
printing the count and each `unclosed file` line -- the line is the only thing
that says *which* file, because the traceback a destructor prints points at the
destructor.  A leak a test *passes* through is now the run's failure, and the
two rules differ in what they can see: `unclosed_handles()` reads the source and
finds an `open()` neither a `with` item nor `.close()`d, the watch reads the
warnings and finds a handle a *library* took as well.  The step stays in the
workflow, with a comment that says what it does and what it cannot, because it
is also the one place that turns a `ResourceWarning` raised outside a
destructor into an error.

Five tests in `tests/test_hygiene.TestTheSourceItself` hold the mechanism: the
exit code of the old command (0, with the traceback in its stderr), a leaked
handle recorded with the file's name, a closed one recorded not at all, a
leaking test that *passes* while the run reports it, and a run that leaked
nothing that says nothing.  The suite the watch runs is clean -- 2248 tests, no
`ResourceWarning`.

The numbers: 2243 tests became **2248**; nothing in the package changed, so
**6032 / 0** statements, **2446 / 51** branches, **99%** coverage, **134
literals in 34 values**, the **1495** citations, the **141** rows (**32**
cited), the **151** sentences, §6's **8** open doubts and the inventory's
**125** of **125** all stand.  The walks read the runner's three new functions:
**3972 calls, 0 wrong** and **914 templates, 827 countable and all filled, 87
the walk cannot count**.

Round 244 is round 241 and 242 again, in the file whose silence costs the most:
`pci_options.json`, the answers of the options dialog.

`saved()` reads the payload key by key and keeps only what this version knows and
only as the type it has -- `if name in OPTIONS and isinstance(value, bool)`.
Both halves of that line were silent, and the README promised one of them out
loud ("a key written by a later version is ignored by an older one instead of
refusing the whole file").  The promise is right: a newer plugin's file must not
stop an older one from starting.  What was wrong is that the file could say
`"report_only": "yes"` -- what a person writes who edits the file by hand --
and the answer was dropped, because `json` reads `true` and `false` and nothing
else, and the *default* of `report_only` is off: the file said "read only" and
the run wrote.  The same line has a second face, `"annotate": 0`, where the
default is on and the run writes a comment the file turned off.  A misspelled
key is the third: `"report_ony"` is read by nobody, and the run is not read-only
either.

Two lines now, printed where the file is read: one names the keys this version
does not read and the options that are read, one names an option whose value is
not true or false together with the answer that is used instead.  The file is
still applied, the keys still ignored, and the README's promise still holds --
what changed is that "ignored" is no longer "unmentioned", and that the sentence
says what the plugin did instead, because "off" is not the same news at
`report_only` as at `verbose`.

The numbers: 2240 tests became **2243** (three in
`tests/test_utils.TestTheSavedOptions`: a key nobody reads is said with the
options that are read, a value that is not a flag says what is used instead --
including the read-only file that writes -- and the file this plugin writes says
nothing); the package is **6032 / 0** statements and **2446 / 51** branches --
two functions with one line each -- coverage stays **99%** with no `except` body
unentered, and the census still reads **134 literals in 34 values**.  The walks
read them: **3966 calls, 0 wrong**, **913 templates, 826 countable and all
filled, 87 the walk cannot count**, **277 names over 17 modules, 662 calls, 26
probes, 0 missing**; citations stay **1495** -- the two new sentences are quoted
by their tests, and a test constant is not a citation -- the checklist has **141
rows** and **32** of them are cited, the sentences the plugin prints are **151**
(**107** quoted whole, 27 partly, 17 explained), and **8** rows of §6 are open,
each with a probe.  §5 and §1 did not move.

Round 243 finished the walk rounds 238, 239 and 240 began: the last place in the
port that split a demangled name on *white space*.

`split_name()` cut a demangled name at the last `::` outside its angle brackets
(round 239) and then took the class for **the last word** of what was left --
`head.split()[-1]`.  A demangled name has two kinds of space in it and they mean
opposite things.  One ends a word: the long form carries an access specifier, a
return type and a calling convention in front of the class (`void __cdecl Dog`),
so the class is the last word and not the whole text.  The other belongs to the
word that holds it: a demangler may write a space after the comma of a template
argument (`Box<std::pair<int, int> >`, `std::map<int, std::vector<char> >`) and
Itanium's anonymous namespace *is* a name with a space in it
(`(anonymous namespace)::f`).  `str.split()` knew neither, so the class of
`Box<std::pair<int, int> >::speak` came back as `>` and the class of
`(anonymous namespace)::f` as `namespace)`.

`_last_word()` keeps a stack of the brackets it is inside -- `<>` and `()` -- and
only a space at depth zero ends a word.  What the class half then feeds is the
constructor test: a name is its class's constructor when the method is the last
scope of the class, and for a template class with a space in its arguments that
test used to compare against `>` and answer "a member".  The port refused the
name either way -- `Box<...>` is not a name this tool composes -- but for the
wrong reason: the counters said "not a name" where the truth was "a
constructor", and a constructor's name *is* the class name.

What this round does not do is what its own finding says: nothing in the plugin
*prints* the class half (the port takes the method), which is why the defect was
inert for eight rounds.  It is a wrong answer to a question the tests ask and
the code does not, and the reason it is fixed rather than left is that the next
reader of `split_name()` has no way to know that.

The numbers: 2236 tests became **2240** (four in `tests/test_port.py`: a class
with a space in its arguments, an anonymous namespace, the last word itself, and
the constructor of a template class being a constructor); the package is **6017
/ 0** statements and **2440 / 51** branches -- the walk and the four bracket
characters -- coverage stays **99%** with no `except` body unentered, and the
census still reads **134 literals in 34 values**.  The walks read them: **3962
calls, 0 wrong**, **911 templates, 824 countable and all filled, 87 the walk
cannot count**, **277 names over 17 modules, 662 calls, 26 probes, 0 missing**;
citations stay **1495** -- the block moved every line of `pci_port.py`
below it and the citations that point past it were regenerated from the previous
commit's own documents, which is what makes the repin exact -- the checklist has
**141 rows** and **32** of them are cited, the sentences the plugin prints are
**149** (**105** quoted whole, 27 partly, 17 explained; this round prints
nothing new), and **8** rows of §6 are open, each with a probe.  §5 and §1 did
not move.

Round 242 asked round 241's question of the other file a person edits and this
plugin reads: the port file.

**A key nobody reads was a field nobody applied, and nothing said so.**  Round
122 made the format open in both directions on purpose -- a field a later version
adds is ignored rather than refused, so an addition does not make every older
copy refuse the file -- and `document_problem()` checks the type of every field
it knows but never asked whether the file carried a field it did not know.  A
`"siganature"` typed into a slot is a slot *without* a signature, and the
signature is what `plan()` compares before it writes a name into a slot that
holds that method in this build: the round-121 check that keeps a name off
another method was silently off, and the apply went ahead with no line to say
why.  It is the same shape as round 241's `"startwith"`: the file says something,
nothing reads it, and the analyst believes it travelled.

The file is still applied -- an extra key is not damage, and the names are what
the user came for -- but one line per place now names the keys that were not read
*and* the keys that object carries: a slot, a vftable and the file itself carry
three different lists, `DOCUMENT_KEYS`, `ROW_KEYS` and `SLOT_KEYS`, which are the
one place the answer lives.  The line is printed by the apply, where the fields
are about to be used, and not by the reader, where nothing is written yet.

The numbers: 2229 tests became **2236** (seven in
`test_port_file_checks.py`: the three places and the damaged shapes, the shipped
file and a converted report, the applied file that still matches, and two keys in
one place being one line); the package is **6005 / 0** statements and
**2430 / 51** branches -- two functions and three key tables -- coverage stays
**99%** with no `except` body unentered, and the census still reads **134
literals in 34 values**.  The walks read them: **3961 calls, 0 wrong**, **908
templates, 821 countable and all filled, 87 the walk cannot count**, **277 names
over 17 modules, 662 calls, 26 probes, 0 missing**; citations stay **1495**
(1039 name a symbol, 125 parameter comments, 331 into code) -- the new block moved
every line below it, and the citations that point past `pci_port.py:130` were
re-pinned by a diff of the file that asserts the old and new line hold the same
text -- the checklist has **141 rows** and **32** of them are cited, the sentences
the plugin prints are **149** (**105** quoted whole, 27 partly, 17 explained), and
**8** rows of §6 are open, each with a probe.  §5 and §1 did not move.

Round 241 read the one table in this repository that is *not* ours: the 486 rules
of `pyclassinformer/lib_classes.json`, which decide which classes are library
code.

**A rule that is empty names every class, and nothing said a word.**  The three
lists of that file are read into the checker as they stand, and an empty
`startswith` rule is a prefix of every name while an empty `regex` rule matches
at the start of every name: one stray `""` -- a comma left behind while editing
the file -- made **every class of a database** library code, and the colours, the
*Lib* column and the port file's `library` field all read that one answer.  Round
182 had been here and asked the file whether an entry was *all* white space; the
question it did not ask is what an empty rule *means*, and the answer is "every
name".  A rule that is empty or only white space is dropped now, and one line
says which list it was in, how many, and why: an empty prefix or pattern names
every class of the database.  An empty `=` rule is dropped too, and the sentence
does not make the wider claim for it -- it names the empty name and no class.

**A key the plugin does not read is a list nobody applies.**  The file's keys
were read one at a time and anything else was skipped in silence, so a
`"startwith"` typed instead of `"startswith"` turned a whole list of prefixes
into nothing while the analyst believed it.  An unknown key is reported once,
with the key and the three keys that are read, and the other lists still work.

What this round did *not* do is as much a part of it: the 485 exact rules are
compared byte for byte with the demangled name IDA gives, and whether a real
database spells `ATL::CFixedStringT<class ATL::CStringT<...>,256>` the way the
file does is a question for a real IDA -- §6's row about the class a name
belongs to is where that doubt lives, and nothing here narrows it.

The numbers: 2225 tests became **2229** (four: an empty prefix or pattern names
every class and is dropped, an empty exact rule is dropped without the wider
claim, a wrong key is said once and its list is not used, and the file this
repository ships is read in silence); the package is **5965 / 0** statements and
**2404 / 51** branches -- the drop is one function with the sentence it prints --
coverage stays **99%** with no `except` body unentered, and the census still
reads **134 literals in 34 values**.  The walks read them: **3946 calls, 0
wrong**, **902 templates, 815 countable and all filled, 87 the walk cannot
count** -- the two sentences' docstrings are templates too, which is why the
count moved and not the code -- **277 names over 17 modules, 662 calls, 26
probes, 0 missing**; citations stay **1495** (1039 name a symbol, 125 parameter
comments, 331 into code) -- the new sentences are quoted by tests, and a test
constant is not a citation -- the checklist has **141 rows** and **32** of them
are cited, the sentences the plugin prints are **146** (**102** quoted whole, 27
partly, 17 explained), and **8** rows of §6 are open, each with a probe.  §5 and
§1 did not move.

Round 240 asked round 237's question of the other place that compares a base with a
class: what a *hierarchy* is when two classes share a short name.

**A base is not every class that begins with the same short name.**  Round 237
fixed `class_bases()`'s *skip* -- the class's own entry -- to compare whole
names, and left the entry it *keeps* stored as `bcd.name.split("<")[0]`: the
short name.  `most_derived()` then compared each candidate's short name with
that entry, so for a class `D : Box<int>` the entry is `Box`, and a function that
writes the vftables of `D` and of `Box<char>` -- two unrelated classes that only
share the template's short name -- was said to write the vftables of one class,
and was named `D::possible_ctor_or_dtor`.  A name, and a false one: the function
belongs to neither class.  The entry is the base's whole name now, and
`most_derived()` asks it as it stands, so that function keeps its name and the run
counts it in `ctors_ambiguous` -- the counter r233 wrote for exactly this, which
could not fire while the comparison was the short name.  What did not move is the
case round 237 was about: `Box<char> : Box<int>` still answers `{'Box<int>'}` for
`Box<char>`, still resolves the chain, and its constructor is still
`Box<char>::possible_ctor_or_dtor`.

The two answers are a pair, and this round is the second half of one sentence: the
entry that is skipped is the class's *whole* name, and the entry that is kept is
the base's *whole* name.  A hierarchy is a relation between classes, and a short
name is not a class -- which is what r236 said about the name a prefix is written
from, r237 about the class's own entry, and this round about the base.

The numbers: 2218 tests became **2225** (one: the two instances that are not a
chain are not a hierarchy -- and the two tests that read a base through its short
name now read the whole one, which is the same count); the package stays **5945 / 0** statements and **2392
/ 51** branches -- a comment and one expression, no new line to measure --
coverage stays **99%** with no `except` body unentered, and the census still
reads **134 literals in 34 values**.  The walks read them: **3942 calls, 0
wrong**, **897 templates, 810 countable and all filled, 87 the walk cannot
count**, **277 names over 17 modules, 662 calls, 26 probes, 0 missing** -- the
three new calls are the test's reads of `ida_name.get_name()`; citations stay
**1495** (1039 name a symbol, 125 parameter comments, 331 into code), the
checklist has **141 rows** and **32** of them are cited, the sentences the plugin
prints stay **143** (101 quoted whole), and **8** rows of §6 are open, each with a
probe.  §5 and §1 did not move; the §6 row that names the classifier's three
lines moved with them, and `PINS` moved with the row (a bare line number here
would be read as a citation of whichever module the paragraph named last, which
is what the citations walk said before this sentence lost it).

Round 239 finished the sweep round 238 started: the `"::"` splits that do not know
about `<...>`.

**A name is cut at the last `::` outside its angle brackets, or the class is a
fragment.**  `split_name()` answered "which class, which method, and is it a
constructor" for the port tool, and for a demangled name it cut with
`str.rpartition("::")` -- the last `::` *in the text*.  A constructor of a nested
template is spelled `Box<std::pair<int,int>>::Box<std::pair<int,int>>(void)`, and
the last `::` in that text is the one inside `std::pair`: the class came back as
`Box<std::pair<int,int>>::Box<std`, the method as `pair<int,int>>`, and the kind
as `member`.  Two facts were wrong, and both were silent.  The **port file** the
tool writes said the class had a method called `pair<int,int>>`
(`vftable_record()`'s `method` field, the one a reader of the file matches a
build against), and the **counter** said `could not be named here` where the
truth is `constructor of another class` -- a name the file has and the tool may
not write, which is a different sentence about a different thing.  The cut is the
same depth-aware one round 238 wrote for `can_be_a_class()`: `_last_scope_cut()`
takes the `::` outside `<>` and nothing else, and the short class (the one a
constructor's name is compared with) is the last scope of the whole name, so the
nested constructor now answers `('Box<std::pair<int,int>>',
'Box<std::pair<int,int>>', 'ctor')` and is refused with `ctor`.  A malformed name
-- one whose brackets do not balance -- is no template and keeps the cut it
always had, which is the answer it had before this round; a name whose only `::`
is inside its brackets (`Box<std::pair<int,int>>` alone) is a class name with no
method in it, and says so instead of reading `std::pair`'s scope as a class.

The same rule was read at the other site that split a class: the short class of a
`??_G`/`??_E`/`??_D`/`??0`/`??1` name.  It cannot see a template today -- the
mangled reader rebuilds no template argument, and answers no class for one -- and
it uses the same helper now, so a spelling it learns later cannot be cut in the
wrong place.

The numbers: 2218 tests became **2224** (six: the constructor of a nested template
and its destructor, the counter word that is `ctor` and not `not_a_name`, the
`method` field of the port file, a name whose brackets do not balance, the
mangled constructor of a template, and the plain names that did not move); the
package is **5945 / 0** statements and **2392 / 51** branches -- one helper and
its callers, and the two lines it added are entered by the tests above -- coverage
stays **99%** with no `except` body unentered, and the census still reads **134
literals in 34 values** (the guard is `len(parts) <= 1`, because a `2` would be a
literal the tables have to account for and one is Python's own).  The walks read
them: **3940 calls, 0 wrong**, **897 templates, 810 countable and all filled, 87
the walk cannot count**, **277 names over 17 modules, 659 calls, 26 probes, 0
missing**; citations stay **1495** (1039 name a symbol, 125 parameter comments,
331 into code) -- the section cites functions, not lines -- the checklist has **141 rows** and **32** of them are cited, the
sentences the plugin prints stay **143** (101 quoted whole), and **8** rows of §6
are open, each with a probe.  §5 and §1 did not move.

Round 238 read the name round 236 writes with the other reader of §7's names: the
port file, which is how a class name leaves one database and comes back into
another.

**One database, two rules about what a name may be.** The classifier has written
`Box<int>::get` since round 236, and `pci_port.can_be_a_class()` -- the rule the
port tool asks before it composes `class::method` -- split the class on `::` and
required every part to be an identifier.  So for `Box<int>` the parts were
`Box<int>`, which is no identifier, and the class was refused: a port file whose
slot was matched **through a base class** (the one path that has to compose a
name rather than keep the file's) got `not_a_name` for every slot of every
template class.  The plugin named a class it could not port, on the same database,
in the same run.  The rule is syntax now: `_split_scopes()` divides a name on the
`::` that are not inside `<>`, `_split_arguments()` on the commas that are not
nested, and `_is_one_part()` asks whether each part is an identifier or a
template of names -- so `Box<int>`, `std::vector<int>` and
`Box<std::pair<int, int> >` (three closing brackets, the way a demangler writes a
pair) are classes, while `<lambda>` has no head, `Vector<>` names no argument and
`Vector<int` does not close.  Where a **mangled** name is composed the old rule
stays and has a name of its own, `can_be_mangled_class()`: the mangling of
`Vector<int>` is `?$vector@H`, not `?speak@Vector<int>@@`, so a template is
refused there for a reason that is about mangling and not about characters.

**The database still has the last word, and now says which name it refused.**
`plan()` already asked `name_ida_can_keep()` -- `is_ident()`, `ida.cfg` -- before
it planned a write, and it records the composed name in the action's `refused`
field so the counter can print it: a class named `Box< int >` with the space a
hand edit leaves is composed by the tool, refused by the database, counted under
`not_a_name`, and the line names the name ("Box< int >::get would be stored with
'_' in it here").  Neither half can be silent now: the syntax decides what the
tool may compose, ida.cfg decides what the database keeps, and a refusal is a
counted name the file had.

The numbers: 2211 tests became **2218** (seven: a template class is a class the
prefix may name, a template of a template, the shapes that are not templates, the
mangled rule that still refuses one, the database's last word at the
`destination_name()` level, a slot matched through a base named under the
template, and the dry run that writes it); the package is **5934 / 0** statements
and **2386 / 51** branches -- the rule is three small functions and their
tests -- coverage stays **99%** with no `except` body unentered, and the census
still reads **134 literals in 34 values** (the scanner counts `::` with
`len("::")` rather than a 2, and the census is what noticed).  The walks read
them: **3926 calls, 0 wrong**, **897 templates, 810 countable and all filled, 87
the walk cannot count**, **277 names over 17 modules, 659 calls, 26 probes, 0
missing**; citations stay **1495** (1039 name a symbol, 125 parameter comments,
331 into code), the checklist has **141 rows** and **32** of them are cited, the
sentences the plugin prints stay **143** (101 quoted whole), and **8** rows of §6
are open, each with a probe.  §5 and §1 did not move; §9.4's three citations into
`pci_port.py` moved with the module and the census caught that too.

Round 237 asked the template question round 236 opened from the other side: what
the *base* classes of an instance are, and what a real database does with the
characters of its name.

**A base is not the class because the two names begin the same way.**
`class_bases()` skipped a path entry whose short name was the class's own, which
is how the class's own entry -- the first of its vftable's path -- was kept out
of its own base list. For ``Box<char> : Box<int>`` the base's short name *is*
`Box`, so the base was skipped too: `bases["Box<char>"]` was empty, `most_derived()`
saw two classes with no chain between them, and a constructor that writes both
vftables was counted as ambiguous and left unnamed -- while the chain is in the
path. The entry that is skipped is now the one that *is* the class (the whole
name it was read from), and a base with the class's short name stays a base.

**The other half of round 236 is a question for a real database, and it is a row
now.** `class_prefix()` writes `<`, `>` and the `::` of a nested template
argument into a name, and whether a database accepts those characters is
`ida.cfg`'s answer, not the SDK's: `name.hpp:233` defines `is_ident()` as "a
valid name (including ::MangleChars)", the model keeps a set of its own, and
`rename_func()` writes with `SN_NOWARN` -- not `SN_NOCHECK` -- and reads the name
back. Row 9.93 asks it, `tools/ida_probe.py` carries the probe (the eighth), §6
has the doubt, and the probe run against the model is already evidence of one
thing: `is_ident("Box<std::pair<int, int> >::get")` answers **False**, because
the space C++03 writes between two closing angle brackets is not a name
character -- so a nested argument is written `Box<std::pair<int,int> >` or not at
all, and a refusal is counted (`name_refused`) rather than lost.

The numbers: 2207 tests became **2211** (four: an instance that derives from an
instance keeps its base, its constructor is named after the instance, a class is
not its own base, and the skipped entry is the whole-name one); the package is
**5882 / 0** statements and **2360 / 51** branches -- the fix removed two lines --
coverage stays **99%** with no `except` body unentered, and the census still
reads **134 literals in 34 values**.  The walks read them: **3911 calls, 0
wrong**, **897 templates, 810 countable and all filled, 87 the walk cannot
count**, **277 names over 17 modules, 659 calls, 26 probes, 0 missing**;
citations became **1495** (1039 name a symbol, 125 parameter comments, 331 into
code) with the new row's three, the checklist has **141 rows** and **32** of them
are cited, the sentences the plugin prints stay **143** (101 quoted whole), and
**8** rows of §6 are open, each with a probe.  §5 and §1 did not move.

Round 236 took the question round 234 left standing -- the class name the plugin
writes from a template's short name -- and the answer found a second silent
loss beside it.

**A short name is not a class's when two classes have it.**  Every name the
plugin writes was ``class_name.split("<")[0] + "::"``, so ``Box<int>`` and
``Box<char>`` both became ``Box::``.  A name is one address's, so the first
instance's constructor took ``Box::possible_ctor_or_dtor`` and the second
instance's was refused by the database -- and counted by nothing: `taken` was
keyed by the whole class name, so the instance that lost never entered it, and
no line of the run said a name had been there to lose.  The folder the same
methods are moved into has always been the whole name
(`/classes/Box<int>/virtual methods/`), so one class was carried in the
database under two names.  `class_prefix()` now answers the short name only
while one class of the database carries it, and the whole name when two do:
`contested_names()` walks the locators and collects the short names more than
one class has.  Nothing is guessed and nothing collides: two instances, two
names.

**A refusal now has a line.**  `rename_func()` answered a bare ``False`` when
`set_name()` refused a name -- another address holds it (a stale name from an
earlier analysis, a name this plugin wrote last run under the old rule), a
character `ida.cfg` does not accept, a name past `MAXNAMELEN` -- and the
function kept its name in silence.  It is counted now (`name_refused`) and
said per name up to `MAX_WARNINGS`, then as "and N more names IDA refused.",
the shape the library flag already had.  The candidates round 234 counts are
*not* counted here: that answer is known before the write (`taken`), so the
rename is not attempted and the refusal it would draw is not reported twice.

The numbers: 2193 tests became **2207** (fourteen: eight for the two instances of
a template -- the names with their arguments, the one that used to be dropped,
the lone class that keeps the short name, a plain class beside an instance,
the virtual methods, the folder and the name, and the two helpers without an
image -- and six for a refused name: the count, the line, a name the analyst
set, the r234 candidates that are not refusals, seven of them counted, and the
"and N more" line); the package is **5884 / 0** statements and **2360 / 51**
branches, coverage stays **99%** with no `except` body unentered, and the census
still reads **134 literals in 34 values**.  The walks read them: **3897 calls,
0 wrong**, **896 templates, 809 countable and all filled, 87 the walk cannot
count**, **277 names over 17 modules, 657 calls, 26 probes, 0 missing**;
citations stay **1493** (1037 name a symbol, 125 parameter comments, 331 into
code) -- §6's row about the class a method is filed under now names
`class_prefix()` at `method_classifier.py:390`, and the pin walk of round 235
named every line that moved under it -- and the sentences the plugin prints
became **143** (101 quoted whole)
with the two refusals.  §5 and §1 did not move.

Round 235 asked every doubt of §6 once more -- the eight rows had last been
checked in round 209, and rounds 233 and 234 rewrote the path a method's class is
read from.  Six of the eight rows still pointed at the code they name.  Two did
not: the row about the class a method is filed under cited
`method_classifier.py:241`, `:242` and `:288`, and the parse has not been at those
lines since round 233 -- the guess comment is at `:257`, the class is read at
`:404`, and the two sites that build the `"<class>::"` prefix are at `:373` and
`:411`.  The
citation resolved anyway, so nothing said a word: the check of the documents asks
only whether a cited line exists, and a line that says something else still
exists.

**A citation is pinned to what the line says.**  `tools/rows_check.py` now reads
§6 for every `module.py:NNN` it cites -- the shorthand `:NNN` is the line of the
module the row named last, a range pins its first line, and a header named in the
same row (`kernwin.hpp:7462`, then `:7438`) is not read as the Python module's
line -- and holds each one against `PINS`, a table of twelve `(module, line)`
pairs and a fragment that line must contain.  Both directions: a citation with no
pin is a complaint (a new citation cannot be added without saying what it points
at), and a pin no row cites is a complaint (a row that moved or went away).  The
walk found all four stale citations of this round on its first run, before either
of them was edited.

**The words of the two rows that moved were wrong too, not only the lines.**  The
row said the class comes from the parse; since round 233 it comes from the
vftable's locator (`class_name = col.name`, `method_classifier.py:478`), a
function that writes several vftables is named after the most derived of them
(`:331`), and since round 234 the candidates that cannot take the one name are
counted and said once.  §6 row 6 says all three now, and the rows about
`GCRF_ALL` (`get_func_colors.py:55-57`) and a half-read locator
(`msvc_rtti.py:1743-1751`) point at the lines that actually hold the claim.

The numbers: 2182 tests became **2193** (eleven: the shorthand, the header, the
range, a pin that holds, a citation nothing pins, a pin that no longer holds, a
pin no row cites, a line past the end, a file that is not there, an inventory
without §6, and the repository's own twelve pins); the package is **5860 / 0**
statements and **2352 / 51** branches -- `tools/` is not the package -- coverage
stays **99%** with no `except` body unentered, and the census still reads **134
literals in 34 values**.  The walks read them: **3878 calls, 0 wrong**, **893
templates, 806 countable and all filled, 87 the walk cannot count**, **277 names
over 17 modules, 646 calls, 26 probes, 0 missing**; citations became **1493**
(1037 name a symbol, 125 parameter comments, 331 into code) because the row now
cites four lines instead of three shorthands that had moved, and the sentences
the plugin prints are **141** (99 quoted whole).  §5 and §1 did not move.

Round 234 took the two things round 233's cross-check found and left standing: a
class with more than one constructor candidate, and a reference the tool cannot
read as a store.

**A name is one address's.**  A class has several functions that write its
vftable -- its constructor, its destructor, the scalar and the vector deleting
destructor, the vbase destructor -- and `Animal::possible_ctor_or_dtor` can only
be on one of them.  Until this round the second and later candidates kept the
`sub_...` names they had and nothing said so: a run that wrote one name and left
two said "renamed 1 possible constructor or destructor" and stopped there.
`rename_vftable_ref_funcs()` counts the ones that *would* have been renamed but
could not take the name (`counters["ctors_kept"]`), and the run says it once:

```text
[PyClassInformer] Warning: 2 functions not renamed: "possible_ctor_or_dtor" is
one name per class, and the comment and the folder still list every candidate.
```

That last clause is what makes the count a note and not a loss:
`change_dir_of_ctors_dtors()` moves *every* candidate into the class folder, and
`pci_annotate.collect_roles()` writes "possible constructor/destructor of
Animal" on every one of them -- so the database says where they are, and only
the name is one.  The count is of this run's renames, which is why a second run
says nothing (`test_a_second_run_says_nothing_about_the_name_it_could_not_take`),
and the singular is its own test.

**The reference type cannot tell a store from a load, and the SDK says why.**
`ida_xref.dref_t` names `dr_O` as *"Offset -- The reference uses 'offset' of data
rather than its value OR The reference appeared because the \"OFFSET\" flag of
instruction is set. The meaning of this type is IDP dependent."* (`xref.hpp:70`),
beside `dr_W` *"Write access"* (`:77`) and `dr_R` *"Read access"* (`:78`).  A
constructor's `mov [rcx], offset ??_7Dog` stores the address as an *offset
operand*, so its reference is `dr_O`, and `dr_W` would mean the vftable's own
bytes had been written; a `lea rax, ??_7Dog` uses the same kind of operand, and
the SDK does not promise the two are spelled the same way.  That is why
`get_data_refs_to()` asks for the addresses and not their types, and why every
name and comment says *possible*: a store could only be told from a load by
decoding the instruction (`ida_ua.decode_insn()`), which this tool does not do.
§183 of [`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md) writes the SDK
text down, with the one distinction the type *can* make -- code or data, which
the annotation already uses (`pci_annotate.in_a_function()`).

The numbers: 2178 tests became **2182** (the four of the name that is one
address's: one name and two counted, the sentence with 2 and with 1, and the
second run that says nothing); the package is **5860 / 0** statements and
**2352 / 51** branches, coverage stays **99%** with no `except` body unentered,
and the census still reads **134 literals in 34 values** -- the counter is a
number in a dict, not a bound.  The walks read them: **3840 calls, 0 wrong**,
**887 templates, 800 countable and all filled, 87 the walk cannot count**, **277
names over 17 modules, 646 calls, 26 probes, 0 missing**; citations became
**1487** (1031 name a symbol, 125 parameter comments, 331 into code) with §183,
and the sentences the plugin prints are **141** (99 quoted whole).  §5, §6 and
§1 did not move.

Round 233 asked whether the constructor and destructor *labels* can be wrong,
and found three ways they were.  None of them was in the RTTI: every one was a
reader of `method_classifier.get_base_classes()`'s paths, which end at the
*subobject* for a secondary vftable and are ordered by depth for the rest.

**The class of a vftable is `col.name`.**  The four readers took the class from
`paths[vftable][-1].name`, the last entry of the hierarchy path.  For the second
vftable of a class with two base classes that path is the subobject chain alone
-- `[Base2]` for the vftable at `+0x8` of `Derived` -- so a function that wrote
that vftable was named `Base2::possible_ctor_or_dtor` and filed under
`/classes/Base2/possible ctors or dtors/` while its locator said `Derived`, and
a virtual method of that vftable (`Derived::b1`) was renamed `Base2::b1` and
moved into `Base2`'s folder.  `rename_vfuncs()`, `rename_vftable_ref_funcs()`,
`change_dir_of_vfuncs()` and `change_dir_of_ctors_dtors()` all read `col.name`
now, which is the class the COL names.

**A derived constructor belongs to the derived class.**  It stores the vftable
of every subobject it has, so one function refers to two vftables, and the name
it got was the one of whichever vftable came first in the paths -- ordered by
depth, which puts `Base1` (a path of one entry) before `Derived` (two).  So the
constructor of `Derived : Base1, Base2` was named `Base1::possible_ctor_or_dtor`.
`vftable_owners()` collects every class a function writes -- the same class
through two vftables is one entry -- `class_bases()` merges the base names of
all the vftables of a class (that is what makes `Base1` and `Base2` both bases
of `Derived`), and `most_derived()` answers the one class every other one is a
base of.  That class's name, and its library flag, are the ones written.

**Two unrelated classes have no owner, and the function is left alone.**  A
constructor inlined into a method of another class, or a body two classes share,
writes vftables of classes that are not in one chain; naming it after one of
them was the guess §6 has been quoting since round 209 in another context.  The
function keeps its name, and the run says how many it left, once:

```text
[PyClassInformer] Warning: 2 functions left unnamed: the name of a function that
writes the vftables of two classes that are not in one chain would be a guess.
```

**What was already right** was checked in the same pass, not assumed.  The
annotation never picked a class: `pci_annotate.collect_roles()` accumulates one
role per vftable, so the function that writes both vftables carries "possible
constructor/destructor of Base1" *and* "of Derived", and a test holds both
texts.  The port file side already refuses the label this round is about:
`pci_port.split_name()` reads `??0` as a constructor and `??_G`, `??_E`, `??_D`
and `??1` as destructors (§4), and `destination_name()` answers `"ctor"` rather
than writing another class's constructor name.  And `rename_func()` still only
replaces a name IDA generated: a function a person named keeps its name, which
is the test `test_a_name_given_by_hand_is_not_replaced` beside the new ones.

**What it still cannot tell** is a *read* from a *write*.  `get_data_refs_to()`
answers the address of the operand, not whether the instruction stores or loads
it, so a function that copies the vptr is named and commented like a
constructor.  The word "possible" is the whole claim (the README has said so
since the feature exists), and the new rule narrows the claim rather than
widening it: a name now needs one class that owns the function.

The numbers: 2166 tests became **2178** (the twelve of
`TestTheClassACtorBelongsTo`: the derived-vs-base name, the second vftable of
one class, the second vftable of a derived class, an unrelated pair left alone,
the sentence that counts them, a name given by hand, two classes of a function
that writes both vftables, the folder a derived constructor goes into, a folder
that could not be made, a second run that finds the library flag set, and the
comment listing both classes); the package is **5853 / 0** statements and
**2348 / 51** branches, so coverage stays **99%** and no `except` body is
unentered.  The walks read them: **3834 calls, 0 wrong**, **886 templates, 799
countable and all filled, 87 the walk cannot count**, **277 names over 17
modules, 645 calls, 26 probes, 0 missing**; the citations stay **1479** (1024
name a symbol, 330 into code).  §1, §5 and §6 did not move: no literal was
added (the census still reads **134 literals in 34 values**), and the four
numbers of §5's `MAX_WARNINGS` row are the same four at four new lines.

Round 232 asked what a run *costs*, which no round had measured: the profile
said `msvc_rtti.RTTIParser.parse()` asks the database for one pointer per slot
of the section it scans -- `ida_bytes.get_64bit()` **1,052,160** times for an
8 MB `.rdata`, 88% of the parse -- and `pci_utils.utils.get_cols_by_col()` walks
every vftable of the database once per locator, which is quadratic in the
number of classes.

**The scan reads blocks now.**  `pci_utils.SCAN_BLOCK` is 64 KB and
`utils.read_block()` asks for that many bytes in one `ida_bytes.get_bytes()`
call, which `utils.block_pointers()` unpacks with `struct.Struct("<Q"/"<I")`.
The scan walks the block with the same checks in the same order (the `colea`
test is the slot in front, read through the block or, at the first slot of a
block, by itself), and a block the database will not hand back whole -- `None`,
which is what `get_bytes()` documents for a range it cannot read -- falls back
to the one-slot-at-a-time read that every slot used to cost.  On one image (an
8 MB data region, 200 vftables) the same parse now makes **128** `get_bytes()`
calls and **0** per-slot `get_64bit()` calls, where it made **1,049,176** slot
reads before; the parse of that image went from **0.63 s** to **0.19 s**.  The
per-call cost in the offline model is Python's, so the wall clock is the
smaller half of the story: in IDA those 1,049,176 calls are C calls into the
database, and 128 of them are one contiguous read.

**The fallback of a COL lookup is a lookup.**  `get_cols_by_col()` finds the
other locators of a class from the xrefs of its type descriptor, and it then
asked every vftable of the database whether its address was in the intersection
-- 1,600 vftables for each of 1,600 locators.  The intersection is looked up in
a `col.ea -> col` index now, built with the grouping cache it shares a call
with: **0.49 s** became **0.38 s** for the 1,600 locators of that image, and the
two term is gone rather than smaller.  The answers are the same ones: all 2,800
locator sets of the 400, 800 and 1,600 vftable images are identical to the ones
the old walk produced, and `test_utils` `test_the_xref_fallback_does_not_walk_every_vftable`
counts the passes over the dictionary (one, not one per locator).

**What else moved.**  §5 gained its 25th row -- `SCAN_BLOCK`, with
`bounds_check.py` case "the scan block" moving `0x10000` to `0x10`, which the
block-read test kills -- the census reads **134 literals in 34 values** (2 new,
one an assignment, one a `getattr()` fallback's shift), the call walk counts
**3809 calls, 0 wrong** and **277 names over 17 modules, 634 calls, 26 probes,
0 missing** (one new call site, `ida_bytes.get_bytes`, already a name IDA's
model has), 885 templates stay 798 countable and 87 not, §182 of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md) writes down what
`get_bytes()` answers for a range it cannot read (the fallback's reason) and
citations became **1479** (1024 name a symbol, 330 into code).  The suite is
**2166 tests** (seven of them on the block scan and the index: a block of one
slot, odd block sizes, a refused block, the read itself, and the count of
passes), the package is **5816 / 0** statements and **2330 / 52** branches.

Round 231 asked for the four buckets to be counted once more, and for the one
that had never been written out to be written out: **not implemented** (§1), **hard
coded** (§5) and **doubtful** (§6) each had their rows and a test per row, but
**unknown** -- 174 names -- had only three numbers in three summaries.  The
three checks that end in "the rest are named, one by one" (`signatures`,
`surface`, `constants`) each printed their rows behind `--verbose` and nothing
added the three up, so 78 + 90 + 6 was a sum nobody had made.

It is a check now, and a table: `sdk_check.py unknowns` gathers the three lists
into one table -- **174** rows, each with its kind, where the model has it and
the reason it is not the SDK's -- writes it into §13 with `--update`, and
compares the document with a fresh walk on every run.  A name that stops being
unknown, or one that becomes unknown, is red until the table is rewritten.  The
`unknowns:` line joined the block of §1 (17 lines became 18) and the table's
figures joined the prose column (7 rows became 8), so the sum is checked twice:
once against its own parts, once against the document.

**What the 174 are.**  None of them is a defect, and this is what each group is:

| The group | How many | What a row is |
| --- | --- | --- |
| callables no header, Python file or wrapper gives a signature to | **78** | a private helper, a `MOCK_*` name, a Python protocol method, or a name the SDK documents in another module |
| names the model exposes and the SDK does not have | **90** | a record the model keeps, a database class of `tests/mock_ida/`, a private name, a double, a name written by a test |
| constants no header gives a number to | **6** | the model's own `KIND_*`, `MOCK_EXECUTE_RESULT`, `WAIT_CALLS` |

The other three buckets were re-read against the code in the same pass and did
not move: §1's **6** sites each answer the type the SDK's own line asks for,
§5's **24** literals are each a bound or a fact with the test that holds it, and
§6's **8** doubts are **7** open, every one of them a question about a live IDA
with a probe behind it.

The numbers: 2154 tests became **2159** (the five of `TestTheNamesNothingSettles`),
and the package did not change, so statements stay **5788 / 0** and branches
**2322 / 51** -- coverage still prints **99%**.  The walks read them: **3800
calls, 0 wrong**, **885 templates, 798 countable and all filled, 87 the walk
cannot count**, **277 names over 17 modules, 633 calls, 26 probes, 0 missing**;
the citations became **1477** (one more, from the hand-written reason of
`udt_type_data_t.append` that the table now quotes), all resolved, none worth a
look.  The API document's section count 180 became **181** and its block 17
lines became **18**.

Round 230 carried "the latest API" one layer further, and found that the check of
the previous rounds was looking at the wrong half of the SDK.  The header marks a
C++ prototype `IDA_DEPRECATED`; IDAPython does not read that macro for
everything it deprecates.  `pywraps/py_<stem>.py` and `python/*.py` keep a table
of their own -- `x = ida_idaapi._ida_deprecated(x, "new_x")` renames a function,
`_ida_deprecated_class` a class, `_deprecated_overload` the old argument type of
one -- and at the pinned SDK it holds **134** names: **123** functions (**7** of
them a member of an SDK class), **5** classes and **6** overloads.  Nothing read
it, and a name in it would have passed every other check: the header has the
declaration, the Python source has the name, and a call takes the arguments the
prototype gives.

`tools/sdk_check.py` reads it now (`python_deprecations()`), and the two official
sources agree on this tree: **8** of the 88 called names are in the Python table
and they are the same 8 the header marks, so **0** names only one source knows;
the fallback analysis holds for both (**0** reached on 9.5).  The 7 member
renames are asked separately, because a call site never reaches them as
`module.name`: `package_mentions` reads **0** of them anywhere in the package,
and the model exposes **0** of the 5 renamed classes.  A name only the Python
table knows is added to the report with the `pywraps` file and line as its
citation and gets a verdict and an exit status like the rest.

The same round asked whether the pin is still the latest SDK, and answered it
with a command rather than a memory: `git ls-remote https://github.com/HexRaysSA/ida-sdk
refs/heads/main` names `04c0a98` on 2026-11-08 -- the commit
`docs/ida-9.5-api-check.md` and `.github/workflows/sdk.yml` both pin.

The numbers: 2143 tests became **2154** (the eleven of
`TestThePythonLayersOwnDeprecations`), and the package did not change, so
statements stay **5788 / 0** and branches **2322 / 51** -- coverage still prints
**99%**.  The walks read them: **3781 calls, 0 wrong**, **877 templates, 791
countable and all filled, 86 the walk cannot count**, **277 names over 17
modules, 633 calls, 26 probes, 0 missing**; the citations became **1476** (the
four into `pywraps/`), all resolved, none worth a look.  The four buckets did not
move: §1 **6**, §5 **24**, §6 **8** (**7** open and probed), unknown **174**.  The
API document's section count 179 became **180**, and its summary block 15 lines
became **17**.
Round 229 asked the four buckets a question no round had: which checks the
repository describes does nothing actually *run*?  The answer was one, and it was
the one that reads the official SDK.  Rounds 187-228 kept
`tools/sdk_check.py` out of the workflows on purpose -- the offline job has no
SDK checkout, and a gate that downloads 300 MB on every push was not what the
repository wanted -- so the comparison was the only gate a hand had to make.  It
had not been made: the document's own `calls` row said **329 call sites** where
the script said **331**, "79 call this repository's own module" where it said
**77**, and "96 of the 333" where the sum of its own two halves says 227 of 331.
None of the offline gates can see that: `sdk_check counts` is the only thing that
reads those numbers, and it is the thing nobody ran.

The SDK is public, so the answer was not "run it more often": it is a job of its
own, `.github/workflows/sdk.yml`, which fetches the **pinned** commit -- the one
this file's `docs/ida-9.5-api-check.md` names, `04c0a98`, the IDA 9.5.0 update --
and runs `sdk_check.py --sdk ... all`.  The pin and the document are held to each
other by a test, so a pin that moves without the document is red, and the
document's 17 summary lines and its prose figures are checked by the job on every
push.  `tests/test_workflows.py` used to *forbid* `sdk_check.py` and `git` in any
workflow; it now allows exactly one job, exactly one URL and exactly one pinned
commit, and forbids the rest -- the offline job is still download-free.

What the comparison itself says about the API is the other half of the round, and
it is that the plugin is on the 9.5 surface: **263 of the model's constants agree
with the headers and none disagree**, **0 of the 331 call sites disagree** with a
documented signature or a header declaration, **0 of the 88 called names is
unknown**, and **8 deprecated functions** are called *only* as fallbacks for older
IDAs -- `get_func_cmt_ea()`/`set_func_cmt_ea()`, `get_func_start()`,
`get_segment_info()` and `get_segment_info_by_num()` are what the plugin calls on
9.5, with the deprecated name reached only when the newer one is absent, so **0**
of the deprecated names is reached on this SDK.

The numbers: 2139 tests became **2143** (the four of `TestTheSdkJob`), and the
package did not change, so statements stay **5788 / 0** and branches **2322 /
51** -- coverage still prints **99%**.  The walks read them: **3758 calls, 0
wrong**, **869 templates, 784 countable and all filled, 85 the walk cannot
count**, **277 names over 17 modules, 633 calls, 26 probes, 0 missing**; the
citations stay **1472**, all resolved and none worth a look.  The four buckets
did not move: §1 **6**, §5 **24**, §6 **8** (**7** open and probed), unknown
**174**; the census of round 228 stays **132 literals in 33 values, 0
complaints**.

Round 228 turned the four buckets on themselves.  Rounds 163-227 asked, of
each *row*, whether it is true; none asked whether the *list* is complete.  Two
of the buckets can be counted by a machine -- §5's literals and §1's empty bodies
-- and `tools/census.py` counts the first: every integer literal of the package,
its role read off its syntax, and every role that decides something held to §5
or §9.4.  The tables were missing nothing that decides; what the walk found was
that two decisions were written more than once -- the pointer width at three
places, the two default colours at five -- and both are one place now
(`ida_compat.ptr_size()`, and the colour names the choosers import).  The census
is also what keeps them one place: a sixth copy of the colour would be a literal
no table cites, and that is a complaint.

Along the way the walk reported its own round's damage before the round could
ship it: the pointer width's one call moved §9.4's `msize == 4` line from 1042
to 1058, and the census said so.  A citation that moves under a change is the
cheapest thing to notice and the easiest to miss by hand.

The numbers: 2113 tests became **2139** (the 26 of `tests/test_census.py`), and
statements **5781 / 0** became **5788 / 0** -- the named pointer widths and
`ptr_size()` -- while branches stay **2322 / 51**, so coverage still prints
**99%**.  The walks read them: **3754 calls, 0 wrong**, **868 templates, 782
countable and all filled, 86 the walk cannot count**, **277 names over 17
modules, 633 calls, 26 probes, 0 missing**; the citations stay **1472**.  The
four buckets did not move -- §1 **6**, §5 **24**, §6 **8** (**7** open and
probed), unknown **174** -- and there is a fifth count now, the one that reads
the first two: **132 literals in 33 values, 95 structural and 37 deciding, 0
complaints**.

Round 227 moved the number table onto itself.  Seven rows of §5 name more than
one site -- the RVA of three, the alignment mask of three, the bit-to-byte unit
of four, and four rows with two -- and the round-225 cases move a row's sites
*together*: the first site that breaks a test hides the rest, so a row can look
held while one of its copies is not.  `bounds_check.py sites` moves each of the
eighteen edits alone.

**Sixteen were seen and two were not**, and the two had the same fault: a test
that computed with the constant instead of naming it.

* the classifier's own `MAX_WARNINGS`.  `test_ui` asked the output for
  `mc.MAX_WARNINGS` lines and for "`total - mc.MAX_WARNINGS` more" -- both true
  for any value of the constant, since the code and the test move together.
  The test now says 5, 8 and "and 3 more" itself, and the classifier's copy of
  the number is a number a test knows.
* `RTTIBaseClassArray.size`, `4 * nb_classes`.  The size is handed to
  `apply_struct()` (which un-defines that many bytes and creates the structure
  over them) and to the re-apply map `collect_struct_eas()` builds -- and no test
  compared that map with a number, so a structure twice as long could be applied
  to the database and no line of output would change.
  `test_the_base_class_array_is_four_bytes_a_base_class` compares it.

The third finding was not a gap: the `get_widget()` limit and the
`get_qmain_window()` limit are two copies of the same 100, and only the first had
a deep chain behind it.  A chain of fifty now drives the second, so a difference
between the two defaults would be a red test rather than a coincidence of
shallow chains.

That is the shape of three rounds now: 225 asked whether a number matters, 226
whether its edge is right, and 227 whether *each copy* of it is held.  The three
tables -- 24 numbers, 13 edges, 18 sites -- are one command
(`bounds_check.py{ check, run, edges, sites }`), and the suite runs `check`.

The numbers: 2110 tests became **2113** -- the array's size, the deep chain, and
the test in `test_hygiene` that says the seven multi-site rows have eighteen
edits (the classifier's test was corrected, not added) -- statements stay
**5781 / 0** and branches **2322 / 51**, so coverage still prints **99%**.
The walks read them: **3706 calls, 0 wrong**, **857 templates, 773 countable and
all filled, 84 the walk cannot count**, **277 names over 17 modules, 633 calls,
26 probes, 0 missing**; the citations stay **1472**.  The four buckets did not
move: §1 **6**, §5 **24**, §6 **8** (**7** open and probed), unknown **174**.

Round 226 moved the other half of every number: the comparison at its edge.
The round before proved that each of §5's 24 numbers is load-bearing -- move it
and a test goes red -- and that says nothing about the *edge*: `len(name) > 240` and
`len(name) >= 240` are two different bounds that share the number 240, and the
same for `<`/`<=` at the cap of the string read, the hierarchy count and the
roles of one comment.  Lines a comparison at the wrong side of its value are the
oldest bug there is, and round 225's table could not see one.

`tools/bounds_check.py edges` is thirteen of them: every comparison a §5 row
guards, with `<` or `>` moved by one.  **Nine were already held**, by tests that
drive the value itself and not a smaller one -- the two slot comparisons of the
vftable walk, the two length comparisons of the string read, the widget walk's
hundredth-parent answer, the fifth warning in both modules that count them, and
the two Qt boundaries (`920` and `0x808080`, each tested one below and one
above).

**Three were not, and all three were the same shape**: a test that drives the cap
with a *smaller* value and never with the cap itself.  The byte-wise scan had a
test with `max_len=4`, the hierarchy had 0, 1 and `0x4001`, and the comment had
six classes where three is the limit.  Each now has one that drives the value
itself: the scan's test **counts the reads**, because at the edge the answer is
"too long" either way and the only witness is the work (`<=` reads one byte
more, at an address the string does not own); the hierarchy's test parses
exactly `0x4000`; the comment's test names exactly three classes and holds that
no "and 1 more" is added.

**The thirteenth cannot be caught, and that is a result**: `len(name) >=
MAX_FOLDER_NAME` cuts a 240 character name to itself, so `name != wanted` is
still false and no digest is appended -- the mutant is the same function.  The
table gained a third verdict for it (`same`, with the proof written down), so a
row that survives because the code is *equivalent* does not look like a row
nobody tested.

The lesson is the one round 225's first pass taught in a different key: a bound
is a number **and** an edge, and a test that only knows "a value near the limit"
holds neither.  `check` now covers both tables, and the suite asks it whether
both are still there -- two tables, 37 mutations, 24 rows.

One cost was the round's own: a test put in the middle of `test_utils.py`
moved a test that three documents cite by its line -- it began at line 408 and
begins at 447 now -- and the gate that reads every citation of the repository
said so three times before the three were re-pointed.  That is what such a gate is for,
but it is also why a round that adds a test half way down a file should expect
to move what cites below it.

The numbers: 2105 tests became **2110** (four at an edge, one for the second
table), statements stay **5781 / 0** and branches **2322 / 51** -- the new tests
take the sides the old ones already took -- so coverage still prints **99%**.
The walks read them: **3702 calls, 0 wrong**, **852 templates, 768 countable and
all filled, 84 the walk cannot count**, **277 names over 17 modules, 633 calls,
26 probes, 0 missing**; the citations stay **1472**.  The four buckets did not
move: §1 **6**, §5 **24**, §6 **8** (**7** open and probed), unknown **174**.

Round 225 asked §5 the question the table had never been asked about itself:
does the test each row names *fail* when the number moves?  Round 218 had read
that column for existence -- the file, the function, a line that holds code --
and existence is not the same as holding the number.  The mask row offered
"`is_vtable()` refuses a misaligned locator pointer"; the test wrote one whose
low bits were `10`, and `10` is refused by `& 3` and by `& 7` alike, so the mask
could have been the wrong one and every test would have stayed green.

`tools/bounds_check.py` is that question as a table: 24 cases, one per row, each
a literal edited at one line plus the test modules the row offers as its proof.
`check` compares the table with the tree and with §5 and runs nothing, and the
suite runs it (`test_hygiene.TestTheMutationsOfSectionFive`); `run` takes a
throwaway copy of the tree per case, applies the edit, drops the bytecode and
runs the modules -- the working tree is never touched.

The first pass was done by hand in a clone, and its result was wrong in three
ways worth writing down.  **A line number taken from §5's own `Site` cell was
not the line to edit**: `mc_tree.py:85` is `if len(name) > MAX_FOLDER_NAME:`
and the constant is at `:63`, so that case edited the wrong line -- which is
why `check` refuses a case whose literal is not on its line rather than trusting
the number.  **Two of the three survivors were the harness's, not the code's**:
an edit that keeps a file's size, made in the same second as the previous
restore, leaves a `.pyc` whose header still matches, and the tests then run the
*old* bytecode -- that was `to_signed32`'s -- while the bit-to-byte row had been
handed `test_ida_compat`, where the `[(2, "Animal")]` assertion lives in
`test_rtti`.  Both died once the oracle dropped the bytecode and named the right
module.  **One was real**: the alignment mask, above.

Then the row-by-row pass over all 24 rows found a second hole the hand table had
walked past, because that table moved `WATCH_INTERVAL_MS` and left
`WATCH_LOOKS` alone: the interval had a test and the *count* had none -- the
older test built a watch with `looks=2` and never said what the default was, so
the watch could have stopped a look early.  The new test in `test_ui` says nine
looks ask for a tenth and the tenth does not.  It also found a citation one
line high: the COL `offset` fallback was cited at `pci_utils.py:740`, the
comment over it, and the code is `:693`.

The two rows that are *meant* to survive are the column widths and the
`78`-column rule, and they did: a width moved by one and the rule cut from 78 to
60 leave every test green, which is what both rows claim.  (One run of the hand
table showed a single failure in `test_the_data_keeps_every_row` that five
reruns did not reproduce -- the class three times and the module twice -- so the
width's verdict is those five and not that one.)  The table's last answer was
**24 of 24 agreeing with their row**: 22 red, 2 green.

The four buckets were tallied again and did not move: §1 **6** not implemented,
§5 **24** hard-coded, §6 **8** doubtful (**7** open and probed), unknown **174**.
What changed is what §5's 24 rows *mean*: each one is now a number that was
moved and a test that noticed, or a row that says in so many words that nothing
depends on it -- the bucket is no longer a list with citations, it is a set of
bounds somebody has tried to break.

The numbers: 2099 tests became **2105** (one for the alignment mask, one for the
watch's count, four for the table itself), statements stay **5781 / 0**,
branches **2322 / 53** became **2322 / 51** -- the two new tests take the other
side of two half-taken branches -- so coverage still prints **99%**.  The walks
read the new file: **3697 calls, 0 wrong**, **843 templates, 759 countable and
all filled, 84 the walk cannot count**, **277 names over 17 modules, 633 calls,
26 probes, 0 missing**; the citations stay **1472**, because the round added no
citation of the SDK.

Round 224 emptied the last list.  §12 of this file has counted the statements
no run executes since round 163 -- 181 at the start -- and four rounds of asking
"is that word true" took it to four lines under one word, `guard`: "a line that
runs where a test cannot be".  The four were the script's `__main__`, the
plugin's `sys.path` fallback, and the plugin's two `run()` entry points.

**None of the four was out of reach; the test was standing in the wrong place.**
A test can stand where IDA stands:

* **the script**, as IDA runs it: `pyclassinformer/pyclassinformer.py` executed
  with `__name__ == "__main__"` -- which is what
  `idat -S"pyclassinformer/pyclassinformer.py"` does.  One test runs it against
  a built database and holds that the whole job happened: the banner, the
  summary, `[PyClassInformer] Done`, and the comment on the type descriptor.
  A second test runs the same file *imported* and holds that nothing happened,
  which is the other half of the guard.
* **the plugin**, as the kernel starts it: `pci_plugin_t.run(arg)` forwards to
  `plugin_mod.run(arg)` (the 7.4 shape), and `pci_plugmod_t.run(arg)` calls
  `run_pci(icon=...)` with the module's own icon (the `PLUGIN_MULTI` shape).
* **the folder the package is in**: the first candidate is
  `<the plugin's folder>/pyclassinformer` -- this repository's layout -- and the
  second is one level up, which is the layout IDA installs (`plugins/` holds the
  file).  A double that answers "not there" for the first, and a reload, take
  the second, and the test asserts both answers.

Statements **5781 / 0**: every statement of the package and of the plugin file
executes somewhere in the suite, and the table under this section is empty with
both of its dictionaries (`MISSED_SHAPES` and `MISSED_SHAPE_TEXT`) -- the
command still refuses a shape no line needs and a line no shape explains, so an
empty list is a result it can hold rather than a state it assumes.

The four buckets were tallied again and did not move: §1 **6** not implemented,
§5 **24** hard-coded, §6 **8** doubtful (**7** open and probed), unknown **174**
(78 callables: 3 the export list has, 36 the model's own -- 35 by rule, 1 named
-- 36 protocol methods, 3 elsewhere; 90 surface names; 6 constants; **0**
unclassified).  Nothing in them was in reach this round, and the round does not
claim otherwise.

The numbers: 2094 tests became **2099** (the five of the new file), the section
count 178 became **179**, statements **5781 / 4** became **5781 / 0** -- every one of the 5781 -- and
branches **2322 / 55** became **2322 / 53**, so coverage still prints **99%**
(53 half-taken branches of 2322, and no statement left).  The walks
read the new file: **3688 calls, 0 wrong**, **825 templates, 741 countable and
all filled, 84 the walk cannot count**, **277 names over 17 modules, 633 calls,
26 probes, 0 missing**, and the citations are **1472** (1023 name a symbol, 125 a
parameter's comment, 324 into code).

Round 223 asked the buckets a question they had not been asked: not *how many*
names are unknown, but *what each one is*.  The unknown bucket said **176**, and
one of its parts was a lump -- 80 callables, of which 41 were "names neither the
Python layer nor a header mentions".  That sentence hid three different things
under one label, and one of them was a contradiction: `signatures` called
`ida_kernwin.UI_Hooks.hook` a name nothing mentions while `surface`, ten lines
away, counted it as a name the SDK has, because the export list
(`api_contents.brief:11034`) has it.

* **Three names were the SDK's, and the walk never asked the export list.**  It
  does now -- the same list `surface` decides with -- and they have a kind of
  their own: the SDK exports the name and no header or Python file signs it
  (`UI_Hooks.hook`, `.unhook`, `chooser_row_info_vec_t.size`).
* **Thirty-six were the model's own, and nothing said so.**  Thirty-five by one
  of three rules -- a `MOCK_` knob, a leading `_`, a member of `_StdDirtree` --
  and one by a sentence (`udt_type_data_t.append`, the mock's way of building a
  structure out of a `qvector` typedef).  A name that is none of the four kinds
  now makes the check exit 1, so the lump cannot come back.
* **Two were names the model had invented on SDK types, and they were removed.**
  `udm_t.is_varmember()` answered `False` for ever -- the SDK's `is_varmember`
  is a `tinfo_t` method (`typeinf.hpp:3651`) -- and `refinfo_t.reftype()` was an
  accessor the SDK calls `type()`.  Neither was called by any code of the
  package or any test.  `surface` could not see them: its test is whether the
  *word* is in a header, and `is_varmember` and `reftype_t` both are.  That is
  how a mock teaches a wrong API to a reader who has only the mock.

So the bucket reads **174** now (78 callables + 90 surface names + 6 constants),
and **0** of its parts is unexplained -- which is what makes it an answer rather
than a count.  §12 did not move: **4** statements, one word, the four lines a
test cannot reach.  §1's 6, §5's 24 and §6's 8 are the same rows.

The numbers: 2086 tests became **2094** (six on the four kinds of a name and two
on the export list as a route), the section count 177 became **178**, and the
package is where it was -- **5781 / 4** statements, **2322 / 55** branches,
**99%** -- because what changed is the model the tests read and the walk that
reads it.  The walks: **3687 calls, 0 wrong**, **825 templates, 741 countable and
all filled, 84 the walk cannot count**, **277 names over 17 modules, 632 calls,
26 probes, 0 missing**, and the citations are **1472** (1023 name a symbol, 125 a
parameter's comment, 324 into code).

Round 222 asked §12 the same question round 221 asked, because one word was
still standing: `input`, seven lines, "a database the corpus does not contain".
A database is bytes, and this suite writes bytes into an image it built, hands
in objects it made, and calls a parser with the address of its own choosing --
so each of the seven was asked whether the corpus really could not contain it.
Six could.  A type descriptor whose name member is not in the structure's layout
(`offsets = {}`), one whose name is `hello` and not `?AVDog@@`, a locator over
such a descriptor (the parse then reports the image's *other* vftable), a range
of eight bytes that is one pointer and no more (`{}`), a base class array whose
path names a different vftable, and a preview of a plan carrying a
`hierarchy_text` comment (`{'vftables': 1, 'unmatched': 0, 'hierarchy': 1}`):
six tests in `test_rtti.py` and `test_port.py`, and six lines leave the table.

The seventh was not an input at all: `msvc_rtti.py:1074` was `if not mangled:
return`, and `mangled` is the decode of what `u.get_strlit()` answered.  That
reader answers `None` -- never `b""` -- for an empty string, which the new
empty-name test asserts, so the branch could not be entered and the line was
**removed**.  That is the third round in a row in which a word of §12 turned out
to hide dead code rather than an excuse; two rounds ago it was `refusal` and
`second`, now `input`, and what is left is **4** lines and **one** word:

| The word | Lines | What it means |
| --- | --- | --- |
| `guard` | 4 | `pyclassinformer.py:210`, `pyclassinformer_plugin.py:11`, and the plugin's `run` twice -- the four lines that run where a test cannot be |

The four buckets were tallied again from the files, not from the last round's
answer: not implemented §1 **6**, hard-coded §5 **24**, doubtful §6 **8** (**7**
open and probed), unknown **176** -- 80 callables + 90 surface names + 6
constants -- and the surface gate at **616** names, **90** not in the SDK, **0**
unexplained.  Nothing in those four moved, and this round does not claim it did.

The numbers: 2081 tests became **2086**, the section count 176 became **177**,
statements **5783 / 11** became **5781 / 4**, branches **2324 / 62** became
**2322 / 55**, coverage still **99%**.  The walks read the new tests and the
same figures come back -- **3681 calls, 0 wrong**, **825 templates, 741
countable and all filled, 84 the walk cannot count**, **277 names over 17
modules, 632 calls, 26 probes, 0 missing** -- and the citations are still
**1465** (1021 name a symbol, 319 into code, 125 a parameter's comment).

Round 221 did not ask the four buckets again from the top -- it asked the last
round's own answer, which is where a list of excuses is most likely to be
wrong.  Every one of the 26 statements carried a word; the question was whether
the word was true.

Two of them were not:

* **the five `refusal`s were not refusals.**  "IDA will not answer, and the
  double cannot make it not answer" is a claim about the double, and the double
  can be made to refuse -- that is what every error path in this suite already
  does.  A demangler that answers for `??_7Dog@@6B@`, an address `func_name()`
  cannot name, a `get_name()` that says `None`, a `func_start()` that raises, and
  a member kind the legacy backend does not write: five lines, five tests, and
  the word is gone.
* **the two `second`s were dead code, and were removed.**  `get_cols_by_col()`
  asked `if not cols` about a dict it had put the column into three lines above,
  so it could not be empty; `apply_document()` asked whether `apply_plan()` had
  refused a plan, and the gate in front of it (`document_problem()`) is a
  superset of the `_unreadable()` that puts a problem into a plan, so the answer
  cannot be `None`.  A test holds the superset claim, so the removal is an
  argument with a check behind it rather than a deletion.

Six more of the `input`s turned out to be reachable with a writable image or a
hand-made object: a slot whose value is the bad address, a vftable in the last
slot of the code segment, an address outside every function, two locators that
agree on one descriptor, a virtual base, and a code segment that starts at
address 0.  26 became **11**, and only two words are left: **7** `input` and
**4** `guard`.

The four buckets themselves are where round 220 left them -- unknown **176**
(80 callables + 90 surface names + 6 constants), doubtful §6 **8** with **7**
open and probed, hard-coded §5 **24**, not implemented §1 **6** -- and so is the
surface gate (616 names, 90 not in the SDK, 0 unexplained).

The numbers: 2070 tests became **2081**, the section count 175 became **176**,
and the package *did* change this time -- two unreachable statements are gone:
**5783 / 11** statements (was 5787 / 26), **2324 / 62** branches (was
2328 / 77), **99%**.  The walks read the new tests: **3681 calls, 0 wrong**,
**825 templates, 741 countable and all filled, 84 the walk cannot count**,
**277 names over 17 modules, 632 calls, 26 probes, 0 missing**, and the
citations are still **1465** (1021 name a symbol, 319 into code).

Round 220 asked §12 the question a list cannot answer: the 60 statements had a
name each and no *reason* each, so a line nobody had thought about looked like a
line that had been thought about and excused.  34 of them were not excuses but
work: a parser takes strings, a row builder takes objects and a walk takes an
address, so each of those 34 is now a test that asks the question the line is
there for -- `_method_from_tail("")`, `_class_from_rest("?$vector@H@@UAEXXZ")`,
`split_name("Dog::")`, `slot_signature("?speak@Animal")`, a `_vftable_facts()`
row that says `1 pure`, a `chd` whose signature is not MSVC's, a walk cut by
`max_entries=1`, a `utils` built without its dicts, an image with no `.text`,
the second of a class's two locators.  60 became **26**.

The 26 left are of four kinds, and each is a word in the table now, checked both
ways -- a line with no word is refused, and a word no line needs is refused:

| The word | In the table | What it is |
| --- | --- | --- |
| `refusal` | **5** | IDA will not answer, and the double cannot make it not answer: a `set_cmt()` that says `False`, `add_struc_member()` that answers no code, a symbol the double's demangler refuses, an address the double always names |
| `input` | **15** | a database or a port file the corpus does not contain: a slot below the first address, a data section shorter than a pointer, a virtual base, two locators that agree on one descriptor only |
| `guard` | **4** | the four lines that run where a test cannot be -- the script's `__main__`, the plugin's `sys.path` line, and the two actions IDA's own UI starts |
| `second` | **2** | a check the caller has already made (`apply_document()` after `document_problem()`, the note's own dict after `utils.__init__`), kept for a caller that does not |

That is the difference between this round and the last one: 60 statements with a
name, then 26 with a reason, and a command that fails when a new statement
arrives without one.  The partial branches moved with them (111 -> **77**).

The numbers: 2035 tests became **2070**, the section count 174 became **175**,
and the package did not change -- statements **5787 / 26**, branches
**2328 / 77**, **99%**.  The walks read the new tests: **3669 calls, 0 wrong**,
**825 templates, 741 countable and all filled, 84 the walk cannot count**,
**277 names over 17 modules**, citations **1465** (1021 name a symbol, 319 into
code), 106 quoted phrases.

Round 219 asked the four buckets a twelfth time: §1's **6**, §5's **24** (every
row's *test* now read since round 218) and §6's **8** with **7** open and probed
are where they were, and the unknown list is still **176** (80 callables + 90
surface names + 6 constants).  What moved is the number §7 has carried since
round 163 without a list behind it: the **statements no run executes**, 69 of
them.

They were not one thing, and the first thing in them was a defect of the tests:
nine of the 69 were `counters = {}` -- the second half of `if counters is None:`
in the three comment writers of `pci_annotate.py`, the three of `pci_port.py`
and the three of `method_classifier.py`.  Every one of those docstrings promises
"a caller that does not care passes nothing" and no test had ever passed
nothing.  Nine tests do now, one per function, and the count is **60**.

The other 60 are of three kinds, and §12 of the document names every one of them
with the function it sits in: a refusal of IDA's the mock cannot produce (a
`set_cmt()` that answers `False`, a read that raises), an input the corpus does
not contain (a slot pointing into `.text` that IDA has not made code, a class
whose two vftables disagree, a truncated locator), and the two guards a script
needs and a test cannot reach (the `__main__` of `pyclassinformer.py`, the
`sys.path` line the plugin runs when IDA imports it).

The table is a command's, like §7's and §10's: `inventory_check.py missed
--update --coverage <json>` writes it out of a coverage run, and the same command
without `--update` compares it with the next one, so a statement a round covers
leaves the table and a new one cannot enter it unseen.  The partial branches
moved with the statements (120 -> 111), which §10's table shows: the nine lines
were the *other* half of nine conditions.

The same question -- what list is behind the number -- was put to the surface
gate, and it answered 29 of its 90 names with the word *written*: a name the
model exposes, the SDK does not have and the model writes to.  The evidence was
any container write anywhere in `tests/`, so a test's ``MESSAGES.append(1)`` --
a local list that shares the name -- stood for the model's record.  It has to be
a mock module's write now, or a write that names what it writes
(``ida_kernwin.MENUS.append``, ``setattr(idc, "REFUSED_MEMBERS", ...)``).  The
29 all still answer, none of them on a local.

The numbers: 2014 tests became **2035** (nine of them the counters, eight the `missed`
command's own, four the write rule's), the section count 173 became **174**, and the
package's statements and branches did not change -- only how many of them a run
reaches: **5787 / 60** statements, **2328 / 111** branches, 98%.  The walks read
the new tests: **3605 calls, 0 wrong**, **820 templates, 736 countable and all
filled, 84 the walk cannot count**, **277 names over 17 modules, 631 calls, 26
probes**, and the citations are **1465** (1021 name a symbol, 319 into code).

Round 218 asked the four buckets an eleventh time and left three of them where
round 217 had put them (§1's **6**, §5's **24**, §6's **8** with **7** open and
probed).  The fourth went from **178** to **176**, and this round the movement
came from a reader rather than a route: `BADADDR` is `ea_t(-1)` (pro.h:523) and
`BADIDX` is `uval_t(-1)` (dirtree.hpp:52), and `constants` had given up at the
cast.  `_evaluate_casts()` reads a cast as the number in its type -- wrapped to
64 bits, which is what the model's `ea_t(-1)` is -- in both spellings and
through a nested one, so two rows of `UNRESOLVED` are gone and 263 of the 269
integers agree with the header instead of 261.

The other hole was §5's **fifth column**, which had been prose since the table
was written: the test each row offers as the proof of its bound.  The first
column was compared with the code in round 199 and each row's site in round 209;
nothing had asked whether `test_a_long_name_is_shortened_but_stays_unique` is
still a test, or whether `test_rtti.py:531` is still the line the row means.
`TestTheTestsSectionFiveNames` asks it four ways, and all 24 rows answer -- with
three doctored copies of the table refused, so the gate is known to see a row
that lies.

The unknown bucket is **174**, and nothing in it is unexplained: **78** callables
`signatures` cannot resolve (**3** the SDK exports by name and no header or
Python file states a signature, **36** the model's own -- **35** by one of three
rules and **1** named one by one -- **36** protocol methods, **3** a name that
belongs elsewhere; **0** unclassified, and the check exits 1 on one) + the **90**
surface names, each under one of eight rules + the **6** constants no header
writes, which are exactly the model's own switch values (`KIND_CODE` …
`WAIT_CALLS`) and nothing of IDA's.  Round 223 took it from 176 by removing two
names the model had invented on SDK types (§8).

The numbers: 2008 tests became **2014** (five on §5's fifth column, one on the
cast reader, and the two casts themselves), the section count 172 became **173**,
and no statement and no branch of the package moved -- the cast reader is in a
tool and the gate is a test.  The walks read the new code: **3556 calls, 0
wrong**, **815 templates, 731 countable and all filled, 84 the walk cannot
count**, **277 names over 17 modules, 631 calls, 26 probes**.  The citations
are **1465** (1021 name a symbol, 319 into code).

Round 217 asked the four buckets a tenth time and left three of them where round
216 had put them (§1's **6**, §5's **24**, §6's **8** with **7** open and
probed).  The fourth went from **229** to **178**: round 216 said a method's
signature could not be read out of a class body because the header writes it
without the class, and the key names the class --
`ida_typeinf.tinfo_t.get_size` is `size_t get_size() const;` inside
`class tinfo_t` -- so `declaration_arity()` asks `class_declarations()` for it
now, and **51 of the model's methods** are compared with the C++ (0 of them
with a different number of required arguments).

Before it compared one, it found that the reader had been reading two classes
wrong since round 206: a forward declaration with a comment after it
(`class tinfo_t;   // type info object`, typeinf.hpp:109) was taken for the
class, and a body was cut at the first `^};` rather than at the brace that
balances, so a class with a nested one -- `tinfo_t` has `type_attr_t` -- was a
stump.  `tinfo_t` read 53 members and now reads 325.  The classes the
`overrides` walk reads were never nested and have no commented forward
declaration, which is why nothing had failed: the numbers did not move by one.

The unknown bucket is **178** = **80** callables `signatures` cannot resolve (41
names neither the Python layer nor a header mentions, 36 protocol methods, 3 a
name that belongs elsewhere) + the **90** surface names + the **8** constants,
against 305 two rounds ago.  What is left of the 41 is the model's own
machinery: `ida_bytes._kind`, `ida_dirtree._norm`, `dirtree_t._children`, and
the whole of `_StdDirtree`, the model's Python implementation of a dirspec.

The numbers: 2004 tests became **2008** (five of them on the two reader bugs and
the new route), the section count 171 became **172**, and no statement and no
branch of the package moved -- both fixes are in a tool.  The walks read the new
tests: **3544 calls, 0 wrong**, **812 templates, 728 countable, 84 uncountable**,
**277 names over 17 modules, 631 calls, 26 probes**.  The citations are **1457**
(1013 name a symbol, 319 into code), `typeinf.hpp:109` and the class at
`:3123` among them.

Round 216 asked the four buckets a ninth time and found the first three where
round 215 left them (§1's **6**, §5's **24**, §6's **8** with **7** open and
probed) -- and the fourth, the **305** names the SDK comparison called *unknown*,
was wrong about 76 of them.  `signatures` read the Python the SDK ships; a
Python binding is generated from C++, and the C++ states the signature twice
more: a `pywraps/py_<stem>.hpp` for the functions the binding rewrites (renamed
into place by `swig/<stem>.i`, `%rename (validate_name) py_validate_name;`) and
the module header for the ones it passes through.  Both are routes of
`check_signatures()` now -- **76 callables compared with the C++ declaration**,
1 through a wrapper and 75 through a header -- and the comparison has a
direction of its own, `model_fits_declaration()`: every call the model accepts
must be one the declaration accepts.

That direction is why the round is not only a bigger number: it found **two
model functions that accepted calls IDA refuses**.  `ida_typeinf.apply_tinfo()`
had `flags` optional where `bool ida_export apply_tinfo(ea_t ea, const
tinfo_t &tif, uint32 flags)` (typeinf.hpp:2795-2798) gives it no default, and
`ida_typeinf.parse_decls()` had two of its four required parameters optional
(typeinf.hpp:2248-2252).  A test could have called either with fewer arguments
than IDA takes and passed; both are three- and four-argument functions now, and
the check is green on the real SDK.

The unknown bucket is **229** rather than 305: **131** callables `signatures`
cannot resolve (85 names neither the Python layer nor a header mentions, 36
protocol methods, 10 a name that belongs elsewhere), the **90** surface names,
and the **8** constants.  Item **171** is the table and the two findings; the
route deliberately does not read a class method out of a header (the line has
neither the class nor a declaration marker), which is what the 36 protocol
methods are.

The numbers: 1996 tests became **2004** (the eight of
`TestTheDeclarationIsASignatureToo`, on a stand-in SDK), the section count went
from 170 to **171**, and no statement and no branch of the package moved -- the
two functions fixed are in the model.  The walks read the new tests too: **3542
calls, 0 wrong**, **812 templates, 728 countable and all filled, 84 the walk
cannot count**, and **277 names over 17 modules, 631 calls, 26 probes, 0
missing**.  The citations are **1451** (1007 name a symbol, 319 into code), the
two this round added being the two prototypes it quotes.

Round 215 asked the four buckets a ninth time, found them where round 214 left
them (§1's **6**, §5's **24**, §6's **8** with **7** open and probed, and the
unknown list is the SDK comparison's three), and measured the two surfaces every
round had skipped: **the mock IDA** the suite runs on and **`ida_compat.py`'s own
branches**.  Both were reported as files of a coverage run and neither had been
read that way.

The model: ``coverage run --branch --source=tests/mock_ida tests/run_tests.py``
says **88%** -- 1903 statements, 187 missed, 472 branches, 62 partial -- over 20
modules, from `ida_search` at 48% and `ida_ida` at 52% to `ida_idp`, `ida_pro`
and `ida_xref` at 100%.  A line of the model that nothing runs is a claim about
IDA that nothing checks, and **21** module-level model functions never execute.
The package calls exactly one of them, `idautils.DataRefsTo()` -- the fallback
in `method_classifier.get_ref_funcs()` -- and asking it found that the model was
wrong: it kept ``xref.type == 1`` (``dr_O``) where the SDK's function is a
generator over ``xrefblk_t.drefs_to()`` (idautils.py:80-94, xref.i:43) and yields
every data reference type, ``dr_O`` through ``dr_I`` (xref.hpp:66-84).  So the
write reference a constructor makes when it stores the vftable into ``this`` was
dropped by the model, and no test could see it: the only test that reaches the
function replaces it with a lambda.  The model now takes the SDK's one argument
and delegates to its own ``XrefsTo(ea, XREF_DATA)``, and one test asks the model
and the package's fallback on the same data.

The layer: `ida_compat.py` was at 616 statements, 19 missed, 224 branches, 23
partial (95%) and is at **1 missed, 2 partial (99%)** -- the eighteen lines and
twenty-one branch sides are item **170**'s table, each with the input that
reaches it.  The two that are left are branches nothing can take, and each has
the test that says why rather than a line deleted to make the number look
better: `_create_struct_legacy()`'s ``else: code = 0`` (``compute_layout()``
raises a ``KeyError`` for that kind first) and `register_menu_action()`'s
``if registered:`` (a second False returns before the attach).

Two of the eleven tests written first were wrong in the way this repository
exists to catch: ``harness.define_class_type(name, ())`` builds a structure with
no members, so the member-type refusal they both asked for happened at
``_udm_index()``'s −1 and never reached the shimmed API -- one passed for the
wrong reason, its twin failed for the right one.  The run said so in one line.

The numbers: 1972 tests became **1996**, the section count went from 169 to
**170**, and the package went from 5787 statements, 87 missed, 2328 branches,
141 partial (97%) to **5787, 69 missed, 2328 branches, 120 partial (98%)**.
The walks read the new tests too: **3527 calls, 0 wrong**, **808 templates, 724
countable and all filled, 84 the walk cannot count**, and **277 names over 17
modules, 631 calls, 26 probes, 0 missing**.

Round 214 asked the four buckets an eighth time, found them where round 213 left
them (§1's **6**, §5's **24**, §6's **8** with **7** open and probed, and the
unknown list is the SDK comparison's three), and measured the one thing no round
had measured: **the gates themselves**.  Every round reports the package's
coverage -- 5787 statements, 87 missed, 2328 branches, 141 partial, 97% -- and
`tools/` is not in that number.  It is now: `coverage run --source=tools
tests/run_tests.py` says **84%** over five files, and the one that is not above
98% is `sdk_check.py` at 78%, which is the one that reads an ida-sdk checkout
this suite does not have.

Of the six missed lines in the other four tools, four are the same line: the
``if __name__ == "__main__":`` a maintainer runs the tool *by*.  `test_the_gates`
has called every gate's ``main()`` since round 178, so nothing was missing --
nothing had looked, because a coverage run cannot follow a subprocess and that
line only exists in one.  The two that are left are branches this repository
gives no input for: `inventory_check._nothing()`'s answer for a bare ``return``
(the line that decides whether a silent handler is silent, and not one of the 97
ends that way), and `tools/sentences.py`'s branch for an f-string (a
sentence written that way would have gone into the count unseen).

`tests/test_the_gates.py` closes them the way this repository closes such things:
`TheTwoBranchesNoRepositoryInputReaches` feeds both the input that is missing,
and `TheGatesAsPrograms` runs the tools as programs -- ``--help`` for the four
that parse options, the wrong ``--root`` answered with exit 2 and the name of the
missing folder rather than a green line about an empty repository,
`rows_check.py` answering exit 1 with the one complaint it has, and
`tools/ida_probe.py` -- the file that otherwise only ever runs inside IDA --
executed as a script against the model: seven rows, none of them from its own
handler.

The numbers: 1966 tests became **1972** (six of the new checks), the section
count went from 168 to **169**, and no statement and no branch of the package
changed.  Item 168's own figures move by six calls and one template, because the
new tests are code the walks read too: **3524 calls, 0 wrong**, **808 templates,
724 countable and all filled, 84 the walk cannot count**.

Round 213 asked the four buckets a seventh time, found them where round 212 left
them (§1's **6**, §5's **24**, §6's **8** with **7** open and probed), and turned
the walks on themselves.  Round 212's third walk reported **607** IDA calls and
**0** wrong: the number was true and the check was empty.  `_definitions()` was
handed a `sources` that held no `ida_*.py` -- the walk read the package, the
plugin and `tests/*.py` -- and it asked for the *module* name where the sources
are keyed by *file*, so every call fell out at "no signature to fit", which is
counted.  A call that is counted and skipped reads exactly like a call that was
checked, and that is the failure this whole file exists to catch.

Three holes, each closed with a test that has to fail if it comes back:

* **the file set** is the directory now, not a list of folders: every `.py` of
  the repository, **76** files.  `tools/` was read by no walk of this file --
  and `tools/ida_probe.py` is the file that runs inside IDA and nowhere else,
  where round 189 found a call that could not run -- and the model under
  `tests/mock_ida/`, which every test's fidelity rests on, was read by nothing.
  The test asks the *directory*, so a fifth folder is read the day it appears.
* **the source lookup**: `sources[other + ".py"]`, and a test hands the walk a
  model source, so a definition it cannot find is red and not silent.
* **the `from` import**: `from ida_bytes import get_32bit` put a *function* in
  the module map, so `get_32bit(...)` was never looked at.  `_ida_functions()`
  reads it as a name and fits the call; no file uses the form today, which is
  why it was safe to be wrong about it.

The walk fits **557 of the 625** IDA calls against a model signature (the other
**68** name a constant, a class or a field, and there is no signature to fit),
with a floor under that number so a regression to counting is red.  Six calls
are skipped on purpose: `tests/test_apidocs.py` writes `set_dock_pos(...,
size=1)` inside `assertRaises` because 9.5 has no `size` -- the one call in the
repository that is wrong by design.

Reading the whole repository moves the other two walks, and the figures here are
the whole repository's now rather than the package's: **3524 calls, 0 wrong**
(was 3081), **808 templates, 724 countable and all filled, 84 the walk cannot
count** (was 607, 567 and 40), and **277 names over 17 modules, 625 calls, 26
probes, 0 missing** (was 268 over 17 with 607 calls).  A missing name is
reported once, by the sweep over the names, with the name.

The numbers: 1963 tests became **1966** (three of the new checks), the section
count went from 167 to **168**, and no statement and no branch of the package
changed.

Round 212 asked the four buckets a sixth time, found them where round 211 left
them (§1's **6**, §5's **24**, §6's **8** with **7** open and probed), and looked
at the other half of what a call is: **the name it asks for**.  Round 211 read
what a call is *given*; nothing read what it *asks*.  A wrong name in
`ida_bytes.get_32bit` is an `AttributeError` at the moment a user needs it, and a
wrong name inside a `getattr(module, "NAME", default)` *probe* never says
anything at all: the fallback is taken on every version and the feature behind it
is quietly off.  `tests/test_the_calls.py` reads it from the syntax tree now --
every `ida_x.name` in the package, the plugin and the suite, every `getattr`
probe, and every call of one, against the model under `tests/mock_ida/`:
**268 names over 17 modules, 607 calls, 26 probes, 0 missing**.  The model is
itself held to the 9.5 SDK by `tools/sdk_check.py`, so the chain package → model
→ SDK is closed at both ends.  One name is on the walk's `ELSEWHERE` list and a
test holds the list to that one: `ida_idaapi.IDA_SDK_VERSION`, which the model
deliberately keeps in `ida_pro` (`tests/mock_ida/ida_pro.py:3-4`, after `pro.h:36`).

The walk also stopped reading its own file: a gate that counts itself moves its
numbers with every edit of its own text -- and did, twice in this round -- so
`_sources()` skips `tests/test_the_calls.py`.  That is why the round-211
paragraph below reads **3081 calls** and **607 templates, 567 countable** where
it read 3111 and 614/574 a round ago; the files counted are the same, minus the
one counting.  (Round 213 reads the whole repository: the paragraph above
restates all three -- 3518 calls, 807 templates, 723 countable.)

`repo_file()` has one silent handler of its own -- a file `os.path.isfile()` has just
said is there and `open()` refuses is a citation this run cannot read -- so the
tools' list went from **6** to **7**, with the same category rule as every other
entry and a test that counts them.

One thing had to be taught to a citation as well: this round cites the *model*
(`tests/mock_ida/ida_pro.py:3-4`), which the checker reported as "no such file
in the SDK" -- its list of local names is basenames, and the model's folder is
deliberately not on it.  `tools/sdk_check.py` looks under the repository root
now for a name the SDK does not have, with the line checked and ``..`` refused;
citations went from **1416** to **1426**, still with **0** hard errors.

The numbers: 1956 tests became **1963** (four of the new walk, three of
`repo_file()`), the section count went from 166 to **167**, and no statement and
no branch of the package changed.

Round 211 asked the four buckets a fifth time, found the three of them where
round 210 left them (§1's **6**, §5's **24**, §6's **8** with **7** open and
probed; the unknown list is the SDK comparison's three), and looked instead at
the one thing no walk in this repository read: what a call is *given*.  Two
shapes of the same failure -- a call whose arguments do not fit the function it
names, and a template with a placeholder its call does not fill -- are both
decidable from the syntax tree, and both kill at run time inside a message that
was supposed to explain something else.  `tests/test_the_calls.py` walks them:

* **the arguments**: every call of a function this package defines, resolved
  through the same module, through `self.`, through the class of a
  `Klass.method()`, or through an import -- **3081 calls, 0 wrong**.  The part
  that is easy to get wrong is which parameter is implicit, and the walk knows
  all three answers (`@staticmethod` none, `@classmethod` `cls`, a plain method
  called on its *class* the instance the caller passes).  The first run of the
  walk is what showed why that matters: it reported **523** calls that could not
  run and none of them was real -- a module-level `build()` and a *method* of the
  same name had been read as one function (87 of the 523), and a keyword had
  been taken for a positional.
* **the placeholders**: every `.format()` and every `%` template -- **607
  templates, 567 countable and all filled, 40 the walk cannot count** (a starred
  tuple, a tuple in a name), each of the forty named by a test rather than left
  as a silence.

Both walks are fed a source that is wrong in every way they know, so a checker
that stopped checking is a red test: the repository's own habit, and the one
thing that separates a walk from an opinion.  What the two do not read is named
as well -- a call on an object whose type the walk does not track, a
`*args`/`**kwargs` site, a decorator that rewrites a signature, and the 40
templates above.

The numbers: 1947 tests became 1956 (the nine of the new file), the section
count went from 165 to **166**, and no statement and no branch of the package
changed -- this round is two walks and their self-checks.  (The three figures
above are as round 212 restated them: the walk no longer reads its own file.)

Round 210 asked the questionRound 210 asked the question of rounds 163, 197 and 209 once more, and the
bucket that turned out to have something in it was the one nobody had walked:
the **26 handlers that catch everything around a call of this package's own,
guarding 29 calls, in 10 modules**.  `tests/test_silent_handlers.py` asks what a
handler *says*; nothing asked what it *guards*.  A broad `except` is right at a
door this code does not own -- an IDAPython call that can raise anything, a file,
a JSON document somebody else wrote -- and it is wrong around this package's own
arithmetic, where the only way it can fire is a bug of ours, which then
disappears into a fallback value.  The walk is the syntax tree: an `except
Exception` whose `try` body calls a function defined in the same module, or a
method of `self`.  (`ida_compat.<x>()` is deliberately not "this package calling
itself": that module *is* the boundary, and its own handlers are in the table
like any other.)

Every one of the 26 turned out to guard a door, and the test holds each answer in
the shape that makes it checkable.  Four kinds, and each is verified rather than
asserted: **body** (11 calls) needs its IDA call in the handler's own `try`
body -- the package function such a handler also calls, `_warn` or `_failed`, is
what runs when IDA answers `False`, not what is guarded; **function** (14 calls) needs
the IDA call in the source of the function it names one level down, which is
where `get_chooser_data()` is `get_chooser_rows()` and `_get_func_cmt()` is
`ida_compat.get_func_comment()`; **callback** (3 calls) must be a `__del__` or a
`__call__`, because a destructor must not raise and a timer callback that raises
is a timer IDA keeps calling; and **repair** (1 call) must contain a bare `raise`, so
the one handler that catches everything around a load's sixty lines is the one
that repairs the record and re-raises (round 129's rule).  A new broad handler
around package code fails the walk until it is given a row, and a row whose
anchor has moved fails too -- the anchor is a literal name (`ida_kernwin.get_chooser_rows`,
`tif.set_named_type`, `open(`) looked for in the place the row says it is.

Nothing else in the four buckets moved, and each has the walk that says so: §1's
six "not implemented" are the callbacks IDA offers and this code answers
`""`/`(NOTHING_CHANGED, sel)`/`None` to, each with the SDK line that makes the
empty answer the right one; §5's 24 hard-coded numbers are the `literals` and
`arithmetic` walks of `tests/test_hygiene.py`, which fail on a site the section
does not cite; §6's 8 doubts are 7 open, each with a probe in
`tools/ida_probe.py` and a row in `docs/real-ida-checks.md` that only a live IDA
can settle; and the unknown bucket is the SDK comparison's three lists
(`signatures`, `surface`, `constants`), whose counts item 164 tabulates.  What
round 210 could *not* close is the same six rows of `docs/real-ida-checks.md`
the previous rounds could not: `get_chooser_rows()`/`get_chooser_obj()`'s real
behaviour (9.92), the `get_32bit()` read the mock cannot fail (9.91), and the
four rows that need a live database to move at all.

The numbers: 1940 tests became 1947 -- the seven of
`tests/test_broad_handlers.py` -- the section count went from 164 to **165**,
and no statement of the package changed: this round is one walk, its table, and
the sentence in §8 that the walk reads.

One finding came from a different walk -- the shuffled suite.  Seven new tests
move every later test, and seed 4 landed `test_port_file_checks` after a test
that reloads the plugin, where `pci_port.is_a_version` -- the alias round 194
wrote to hold "the one place that rule is written" (`pci_port.py:1057`) -- is no
longer the `is_a_version` of the `pci_config` module the rest of the run reads.
Not a behaviour bug: `ida_idaapi.require()` reloads the module it is given (the
package calls it in the twenty places `sdk_check` lists), the alias keeps the
function that was current when the port module was imported, and the rule is
pure.  What was wrong is the *test*: it compared two objects where round 194's
claim is one body.  It reads the port file's source now -- the port may name the
rule and may not write it again -- and seeds 1-6 are green.

Round 190 asked which files of the repository no walk had read, and the answer
was the suite itself: `tests/*.py` and `tests/mock_ida/*.py` -- 53 files -- were
the last Python the rule of round 54 had never seen.  Four of their handlers say
nothing (two in the model, a reader that skips a file that does not parse, and a
`tearDown`), and they are a third table with the same rules; a silent `except` in
a test is the worst place for one, because a test that stops testing goes on
passing.  The round added the rule that keeps the story from repeating -- every
`.py` file of the repository is read by one of the three walks -- and turned the
same question on the probe script: its decorators are what four of the five
rules of `rows_check.py` read, and its `PROBES` tuple is what `main()` runs, with
nothing comparing the two, so a probe could be written, counted as a row's
evidence and never executed (the fifth invariant; the runtime half is a test that
compares the file's syntax tree with `run.function`).  Two more findings came
from looking at what the suite *asserts*: three tests held only "must not raise",
which a destructor that did nothing also passes (each now holds what the code did
-- the unhook was tried, the entry is still there, the probes run), and the two
colours `get_func_colors.py:11-12` names are spelled a second time in five
signatures of four other modules, which `tests/test_colors.py` now holds equal to
the names and to the light theme.  The round's own additions changed the draw of
`--shuffle`, and seed 1 failed: a fifth test that passes only in the order it was
written in -- `TestReportWithoutRTTI` read the session's `LAST_RESULT` without
emptying it, so in the other order it exported a report another test had left and
wrote `/tmp/never.json`.  It now resets the session and asserts that no file
appears, and seeds 1-10 are green.  Tools' coverage is 83% (2108/319 statements,
1108/74 branches: the two readers and the probe's `except` are entered by tests
now, and what is left in the four tools that need no SDK is one `sys.exit(main())`
line each), the package unchanged at 5823/146, 2344/168, 96%.

Round 189 measured what the *tools* do that no test runs -- coverage of
`tools/` had been measured once (round 178: 78%) and never again -- and found,
in the tool that exists to answer row 9.37, a call that could not work:
`ida_probe.py` asked `get_chooser_rows(chooser, GCRF_ALL)` where the documented
form is `(cri, chooser, what)` (the out-parameter first, as the plugin's own
calls pass it).  Every run had printed the early return above it ("no Functions
chooser in this session"), so the wrong call had never been made by anything; a
test that opens a Functions chooser in the model reached it, raised `TypeError`,
and turned it into the one line no row asks for ("the probe itself failed").
The probe reports the answer and the row count now.  The same measurement found
the rest of the branches no run had entered: the wrapper that keeps a failing
probe from hiding the five behind it, row 9.39's two `apply_tinfo()` calls (it
stopped at "run the plugin first" because nothing registered the structures),
row 9.90's list of mangled names (the fixtures' functions are not mangled), the
three `return []`/`return {}` of `rows_check.py` for a tree with no §6 or no
probe script and its "§6 names no row that settles it" -- the rule of round 168
-- the default report mode of `sentences.py` (the mode a person runs) and
`--verbose`, `inventory_check.py`'s `main counts --update`, `without_block()`
without the markers, a parameter defaulted to `None`/`True`, and a package file
`tokenize` refuses.  `tools/` is 85% now and the four tools that need no SDK are
99%; `sdk_check.py` is 78% because its input is a 30 MB SDK checkout the
suite has only a two-file stand-in for, and the hand run
(`sdk_check.py all --sdk <sdk>/src`, exit 0 on this tree) is what exercises the
rest.  The silent-handler rule of round 54 read the package and the file IDA
loads; the tools that say everything about the package were read by nothing, and
six of their handlers say nothing -- including `sdk_check.py`'s skip of a file of
the *model* that does not parse, which would have compared fewer names and
reported nothing.  They are a second table with the same rules, and the model
one's harmlessness is written down with it: the suite imports every file of
`tests/mock_ida/`.  The fixed call asked a question of its own that no test
can answer either: `kernwin.hpp:7462` names `get_chooser_rows()`'s second
parameter a caption and the plugin hands it the object `get_chooser_obj()`
answered, while the model answers `True, 0 rows` for any key it does not
hold -- so the doubt is row 9.92, with a seventh probe that asks both forms,
and the tools' coverage is 83% (2072/321 statements, 1084/74 branches, and row 9.92's probe is why the two grew after the first measurement).

Round 188 ran the suite in an order it had never run in.  `--shuffle` (a seed,
printed, so a red run is reproducible) makes three things visible that the file
order hid: `test_export_actions_are_available` read `ida_kernwin.ACTIONS`
without registering the entries it looked for, which passes only where another
test registered them first -- the mock keeps `ACTIONS` across a reset, because in
IDA the actions belong to the session; the two `TestOneStepFailing` tests
replaced a class attribute and then imported the plugin, whose modules load each
other with `ida_idaapi.require()` -- which *reloads*, re-creating the classes, so
the replacement was applied to an object nothing used any more; and
`TestTheParsersOwnFallbacks` used the five RTTI structures the test written
before it happened to have registered, which takes the "conflict" branch of
`create_struct()` (and a `BADADDR` tid) when the database on hand has another
layout.  `reset_modules()` loads every module of the package now -- the imports a
test makes are no-ops, so what it replaces is what runs -- the actions test
registers its three entries, and the fallbacks test registers the structures once
before it patches.  The order is a step of `.github/workflows/tests.yml` and four
tests of `tests/test_workflows.py`, and what it proves is that *one* other order
works, not that every order does: the file order hid four tests for as long as it
was the only order.  The reset is a hand-written list of every record the model
and the package keep, and nothing checked that it *was* the list: the walk in
`tests/test_the_tests.py` now requires every record something writes to, to be
reset or in `harness.KEPT` with a sentence (and holds the sentence -- a kept
record is one no module of the package reads).  It found nine records that were
not reset at all: `ida_compat`'s three caches (`_APPLIED`, `_KEPT_TYPES`,
`_UNTYPED`, through `reset_cache()`), `msvc_rtti`'s type descriptor cache and its
"the analysis did not finish" list, and the four records of the two action
modules -- the library filter, the filter's "said once", and one set of failed
registrations in each of `pci_chooser` and `pci_port`.  The same question about the three
read-only tools found that a `--root` that is not the repository ended in a
`FileNotFoundError` with a line of the tool in it; they name the file they wanted
and exit 2 now, which is what `sdk_check.py` has always done.

The gates have a workflow now (round 187): `.github/workflows/tests.yml` runs
the suite and the four offline gates on every push and pull request, and the two
workflow files are held by `tests/test_workflows.py`, because a file that says
what will run is a file nobody reads until the push fails.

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

Round 167 completed the four walks of round 163: the call graph is now the sixth
of `tools/inventory_check.py`'s walks, and it found that the hand list of §4 had
nine rows where the tree has fifty-two definitions no line of the package reads.
Each one is answered by *what* calls it -- IDA by name (`chooser_t`'s callbacks,
`action_handler_t.activate()`, the two UI hooks, the dirtree callbacks), Python
by protocol (`in`/`len()`, `repr()`, the timer, the garbage collector), or a test
through a seam -- and the two helpers nothing but their own test calls
(`can_use_qt()`, `get_qver()`) say so in their row, because that is the whole of
their documentation.

Round 166 turned the four walks of this file into one script and added the two
they were missing.  `tools/inventory_check.py` reads the package and the plugin
file, finds 56 things that need an answer -- 12 bodies that do nothing, 16
parameters nobody reads, 11 comments that admit something, 8 literal bounds, 9
words compared in two places or more -- and fails unless every one of them is in
its list with a sentence and §9 of this file is the table it writes.  The round
removed what the parameter walk found (`rtti_parser.run(icon)`,
`rtti_parser.prepare(force)`, `pci_report._addr(ea, u)`,
`does_class_match_regex_ptns(name, ptns)`) rather than answering for them, and
the file still has one argument this walk cannot see: the one a *docstring*
would have admitted, because a docstring is documentation.

Round 165 turned the silent-handler walk towards the file IDA loads: `scan()`
reads `pyclassinformer_plugin.py` besides the package, the entries it needed
there are on the list (`_file_date()` and `_version()` as `fallback`; a previous
load's name, `__del__` and the teardown's two as `cleanup`), and
`test_the_walk_reads_the_file_ida_loads` fails if the walk's answer for that file
and the list ever differ -- so the list cannot shrink back to the package
without saying so.

Round 187 asked what runs all of this, and the answer was: a person.  The
repository had one workflow -- the spelling job -- and nothing ran the suite, the
six walks, the rows check or the sentences check on a push; the one workflow was
also a file no test read, which is how its ignore list stayed wrong until round
182 read it by hand.  `.github/workflows/tests.yml` runs the suite (once as it
is, once with an unclosed file as an error) and the four gates that need no SDK,
one step each, and says in the file why the SDK comparison is not there (round
268: it is the three runs of the suite and ten gate steps now, and
`tests/test_workflows.py` holds that list in both directions -- two of the ten,
`bounds_check.py` and `census.py`, were gates the README named and no job ran): it
needs a 30 MB checkout that is not vendored, and a job that half-ran it would be
a gate that reports green without running.  `tests/test_workflows.py` reads both
files -- every `run:` is `python3` and a script that is in the repository, nothing
installs anything, the gate list is the documented one, the spelling job's three
words each still have their reason.  The same question about the options found
the last list that nothing compared: the dialog's thirteen checkbox ids and
`OPTIONS` were two lists of the same fourteen names, and `OPTIONS` was not
compared with the constructor's parameters either, so a name added to one and not
the other is an option that is never saved and never shown.  Both are pinned now
and that deferral -- the one this file and the API document carried for four
rounds -- is closed.

Round 186 asked the same question of the check that asks it about names, and
found that a third of the answer was not looked at.  `surface` compares every
name the model exposes with the SDK's own, and its walk read the module body and
one level of a class body -- so `Form.FormChangeCb`, `Form.RadGroupControl` and
`Form.ChkGroupControl`, classes inside a class, never reached the comparison:
renaming `RadGroupControl` to `RadGroupContorl` left the report at "613 names, 90
not in the SDK" and exit 0.  The 90 names it did print were one line with no
reason and no exit code of their own (84 to 90 over rounds 137 to 154, unnoticed),
so `ida_bytes.get_32_bit`, a name the plugin invents, joined them as the 91st.
The walk descends now (616 names) and each missing name is classified by a rule
whose evidence is printed -- private, the double's `MOCK_` names, a module of the
model, a member of its database, or a record something writes to -- with two
names in a table and nothing explained for free; an unexplained name or a stale
entry exits 1.  The same question about the *documentation* found a paragraph in
§4 quoting what the unresolvable callables are made of with the figures of the
round that wrote it (`214`/`151`/`63` where the block said 224/173/39/12): the
§1 table rows are compared with the block and the paragraph ten lines below it
was compared with nothing.  Its figures are the block's now, and a test reads it.

Round 185 asked the SDK check the same question.  Its audit of the model's
uppercase names put every name it could not resolve into one printed line and
exited 0 -- and a misspelled IDA constant lands in that line exactly like the
model's own switch values, so a typo would have passed the check that says every
name is accounted for.  The eight are a table with a reason each now, a name off
it fails, and an entry that resolves again fails too.

Round 184 asked the same question of the inventory's own account of the code, and
found three names in it that no module has (a `get_version`, a `menu_state` and a
`_verdict`, two of them renamed long ago and one never written) and one claim
that was wrong about the suite: the last silent handler was said to need a real
database to enter, while two tests beside it had been raising the same call since
round 159.  A test enters it now -- the class is gone from the report and nothing
is printed -- so of the handlers no test enters six were left, and none of them
was silent: they were the module-level `ModuleNotFoundError = ImportError` shims.
Round 208 took those six too (§4's fourth bullet of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md)): four were the shims,
deleted, and two were the IDA 7.4 fallbacks of the entry point, entered by a
test that loads the plugin against a mock without `PLUGIN_MULTI`.

Round 183 asked the same question of three more, and found that both files this
module writes (`pci_options.json`, `pci_export.json`) declare a format version that
neither reader looked at: a file written by a newer copy on the same plugin folder
was applied to this copy's option names.  A picture of the options form with six of
its thirteen boxes had been abandoned rather than corrected -- nothing read the
`images` folder or the links to it -- and `ida-plugin.json`, which the installation
section tells a user to copy, was parsed by nothing at all and declared no version,
while the plugin prints one on load.  And a run of the suite failed once on a test
nothing had touched: the four-version comparison of one report included the clock,
so it failed whenever the four parses crossed a second boundary.

Round 182 ran the two things the repository ships and nothing here runs: the data
file of known library classes, one of whose 486 exact rules was
`"_AFX_COLOR_STATE "` -- a trailing space, next to the entry it was meant to be,
so a rule that can never match, and the check for it asked only whether an entry
was *all* whitespace, one word short of the question; and the spelling job in
`.github/workflows/codespell.yml`, which has been failing on every push since
`ptd` (``ptr_type_data_t``) and `referers` (the version-1 key the documentation
quotes on purpose) were written.  Fixing the second found the third, here: round
181 had left two paragraphs saying the same thing and a column of this table
labelled twice, and nothing read either.

Round 181 asked what counts as a test reading a sentence: a docstring did, so one
line of `report_menu_entries()` had been "read" for twenty rounds by a paragraph
about the bug that used to print it, and twelve letters of an unrelated phrase
were the next best evidence.  The walk skips docstrings now and the line has a
real assertion.  The same question turned up three more: the documentation's own
copy of the checks' output had been three lines stale since round 175 (611
against 613) because the hand run was read through `tail -3`; and
`-W error::ResourceWarning` printed seventy-two unclosed handles.  Two of the
stale figures need no SDK and are tests now, and every `open()` is closed.

Round 180 asked the gate in front of the write: `document_problem()` has
seventeen refusals and five had never been reached, and asking turned up the
defect -- the two version checks took any `int`, so `"format_version": true`
passed as version 1 in the port file and in the report both, the one place in
this module without the `isinstance(..., bool)` guard the row numbers carry.
Five statements are covered now (148 missed, was 153) and five branches (168
partial, was 173).

Round 179 asked about a string measure: two places counted characters where
the C side counts bytes -- the fixture's type descriptor (which cut a
non-ASCII name at the block's edge) and `MAXNAMELEN` (a `char[512]`, so 511
bytes and not 511 characters).  Both are in §2 now; the two new
statements are `name_too_long()`'s return and its `def`.

Round 178 asked the gates themselves: coverage of `tools/` was 78%, and the
unrun statements were bunched in the four `main()` bodies -- the exit code,
which is the only thing a gate ever says.  `tests/test_the_gates.py` now runs
each gate on this checkout (exit 0, summary cross-checked against an
independent count) and on a copy with one deliberate break (exit 1, and the
break named), and found that two of the five could not even be given
arguments.

Round 177 asked the suite a question of *coverage of an axis* rather than of
lines: 241 fixtures were built at 64 bits and 11 at 32, so the report, the
port file and the comments had never parsed a 32-bit database.  The answer
was that they behave -- `tests/test_both_widths.py` now holds the two fields
that encode the width (the locator's signature and its `pSelf`) apart from
the ones that must not differ (the classes, the methods, the summary, the
rows of every writer).

Round 176 turned the question on the suite itself -- 1650 tests and the only
thing that says the code works -- and found one of this campaign's own tests
was a copy of its neighbour with a name that promised something else.  The
three walks that find such a test (a copied body, a tautological assertion, a
method defined twice so that the first disappears) and the fourth that finds a
skip are `tests/test_the_tests.py`.

Round 175 asked the question the probe script had raised and nobody had answered:
*does it run?*  Against `tests/mock_ida/` two of its six probes died on their
first call -- `get_chooser_obj()` and `idautils.Functions()` were documented in
the SDK and missing from the model -- so the model grew both and
`tests/test_ida_probes.py` now runs every probe, holds that it answers, and
holds the rows it answers against the rows §6 of this file names -- six then,
seven since round 189.

Round 174 was the last cross-check of the series, and it found a paragraph the
rounds had left behind: "The lines the offline suite never runs" still quoted
the statement, branch and test totals of round 165.  Those numbers now live in
§7 only -- this table -- and `tests/test_docs.py` refuses to let the prose quote
a suite size again, so the fix is structural and not a corrected number.

Round 173 checked a claim instead of a table: the README promised that "none of
the standard-library names added after 3.8 is used", and the gate behind it was a
list of nine names matched without their receiver -- so it could not have grown
without refusing `os.walk()`.  The rule is now three tables (a module that
arrived later, a call on *that* module, a name that cannot be anything else
here), 34 entries where there were nine, and the tree is clean under all of them;
the README says "a floor of names and syntax, not a run", which is what a test
can hold.

Round 172 is the cross-check that found this file's own neighbour out of date:
item 102 of the API document still listed five walks and a sample output of "48
findings", two rounds after the sixth walk was added.  Nothing held the table, so
`tests/test_inventory_check.py` now reads it and compares each row with what the
tool reports on this tree -- every walk, once, in the tool's order, with the
tool's number.

Round 171 made the open doubts *collectable*: `tools/ida_probe.py` runs inside
a real IDA and prints, per row, the values this code branches on -- the kernel
version and `get_chooser_rows(GCRF_ALL)` for 9.37, `apply_tinfo()` with and
without `TINFO_DEFINITE` for 9.39, a second `set_dock_pos()` for 9.68, the four
`RTTI*` types by tid for 9.89, the mangled function names for 9.90 and six dwords
of a locator for 9.91.  Nothing in it asserts: a probe that cannot be answered
says why and the next one still runs.  The gate grew the matching fourth
invariant -- every row §6 names must have a probe, and every probe must be a row
-- so a doubt cannot enter the table without the evidence standing next to it,
and `tests/test_rows_check.py` compiles the script, because a syntax error in it
would otherwise be found by a person, inside IDA, at the worst moment.

The section above got one more reading in round 252: §7's table counts the
tests a round ended with, and the paragraphs under it state in words how many
that round added.  The two had never been put side by side, and two of the nine
sentences that state a count were wrong -- round 189's said nineteen where the
column grew by 21, round 193's said ten where it grew by 11 (twelve tests added,
one removed).  `inventory_check.py check` now reads the table's `tests` row and
every "Round N's <count>" and "the <count> tests of round N" in the prose, and
refuses a number that is not the growth; a paragraph reworded out of the two
shapes is a refusal too, because a round this check cannot read is a round it
does not compare.  The suite's size at the six commits around the two was
measured to decide which side was right (rounds 188, 189, 190, 192, 193, 194:
1750, 1771, 1791, 1825, 1836, 1838), and it was the column.

Two more readings joined it the same round, and both are of the same kind -- a
sentence of this file that a machine could check and no machine checked.  §11's
duplicate walk is a function now (`duplicate_bodies()`), its three names are
`DUPLICATES_NAMED`, and `check` runs it: a fourth function written twice is
named, and so is a name the section keeps after the code has one copy again.
§13's two tables are compared the same way (`check_contents_tables()`): a row is
matched to a kind by the words the line prints, and a count the line does not
print -- or a row that is no longer there -- is a refusal.  Neither had drifted
when the checks were written, which is what "a number nobody read" means: they
were right, and nothing would have told us if they were not.

Round 168 pointed a fourth script at the two files that list these questions --
`docs/real-ida-checks.md` (the checklist) and §6 above (the shorter table of the
same doubts).  It holds three things: the row ids are contiguous per section and
appear once, every `row N.M` that a document, a test or a tool names exists in
the checklist, and every row of §6 names a row or says `nothing`.  The last rule
would have caught this file's two oldest loose ends, and did: "the dock rows of
`real-ida-checks.md`" pointed at a file and not at a row (it is row 9.68), and
"a real binary where two prefixes fit" pointed at nothing (`method_classifier.py`
guesses the class from a symbol's name, and no row asked what the guess picks
when two prefixes fit -- row 9.90 does now).  The README's count of the checklist
("of the 135 rows there") had also drifted two rounds behind the file; the test
that holds it now reads the number out of the README and compares it with the
checklist.

## 9. The six walks, as a table

Round 163 wrote this file by walking the source four ways -- the comments that
admit something, the syntax tree, the call graph, the literals that bound a
run.  Round 166 made three of the four a script, `tools/inventory_check.py`,
and added the walk that was missing; round 167 completed it with the fourth --
because a walk a person runs once is a paragraph and the same walk as a script
is a gate:

| Walk | What it finds |
| --- | --- |
| `bodies` | every function whose whole body does nothing: `pass`, a bare `return`, an empty container or a constant |
| `parameters` | every parameter of every function that is never read (`self`/`cls` aside) |
| `comments` | every `#` comment -- not a docstring -- carrying one of the words an admission is made with |
| `literals` | every integer *default argument* that is not `-1`/`0`/`1` and not a colour |
| `strings` | every string literal *compared* in two places or more: a word that travels between functions |
| `reach` | every function, method and class no line of the package reads -- the call graph, which cannot tell a callback from dead code |

Every finding must be in the script's list with a sentence that says why it is
the right answer or where the doubt is settled, and this section is written by

    python3 tools/inventory_check.py counts --update

so the table below cannot fall behind the source: a finding that appears, an
entry whose finding is gone, a sentence shorter than a sentence, and a removed
argument §3 does not name are all an exit 1.  The line numbers move with every
round; they are the script's, not a reader's.

<!-- inventory_check:begin -- written by `inventory_check.py counts --update`, checked by `inventory_check.py counts` -->

### 9.1 The bodies that do nothing

| Finding | Where | Why it is the right answer |
| --- | --- | --- |
| ``my_dirspec_t.get_attrs`` | ``mc_tree.py:142`` | A folder is a class name and a row is a method name, so the answer is the empty ``qstring`` the SDK declares (dirtree.hpp:146). |
| ``my_dirspec_t.unlink_inode`` | ``mc_tree.py:155`` | The SDK's own body marks the parameter unused -- ``{ qnotused(inode); }`` (dirtree.hpp:156) -- and this dirspec owns no resource: an inode *is* its position in ``inodes``. |
| ``mc_tree_t.OnRefresh`` | ``mc_tree.py:536`` | ``None`` is the SDK's own answer -- ``return None # call standard refresh`` (choose.py:121-123) -- and the rows are built once, in ``__init__()``. |
| ``SymbolVftable.flags`` | ``msvc_rtti.py:1962`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``SymbolVftable.flag_names`` | ``msvc_rtti.py:1966`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``SymbolVftable.nb_bases`` | ``msvc_rtti.py:1970`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``SymbolVftable.bca_skipped`` | ``msvc_rtti.py:1974`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``SymbolVftable.bases`` | ``msvc_rtti.py:1983`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``SymbolVftable.paths`` | ``msvc_rtti.py:1987`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``SymbolVftable.get_paths_by_offset`` | ``msvc_rtti.py:1994`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``SymbolVftable.get_hierarchy_order`` | ``msvc_rtti.py:1997`` | A vftable that only a symbol names has no RTTI to read, so every property of the stand-in answers "not there" and one renderer handles both kinds of row (``has_rtti = False`` is what tells the surfaces to skip the RTTI lines). |
| ``pci_chooser_t.OnInit`` | ``pci_chooser.py:336`` | The SDK's own example returns ``True`` from ``OnInit()`` (examples/ui/tabular_views/custom/choose.py:80-82): the callback is optional and this list is complete as soon as it is built. |

### 9.2 The parameters nobody reads

| Finding | Where | Why it is the right answer |
| --- | --- | --- |
| ``my_dirspec_t.get_name`` ``flags`` | ``mc_tree.py:130`` | The flags are the dirtree API's ``name_flags`` (dirtree.hpp:131-132, the declaration at :134-137) and the name does not depend on them. |
| ``my_dirspec_t.get_attrs`` ``inode`` | ``mc_tree.py:142`` | The dirtree API passes the inode (dirtree.hpp:146); the attributes of a folder do not depend on which entry is asked about. |
| ``my_dirspec_t.unlink_inode`` ``inode`` | ``mc_tree.py:155`` | The dirtree API passes the inode (dirtree.hpp:156); nothing is freed here, so which one it is cannot matter. |
| ``mc_tree_t.OnRefresh`` ``sel`` | ``mc_tree.py:536`` | The chooser API passes the selection (py_kernwin_choose.py:385) and this list is rebuilt from the parse, not from the selection. |
| ``SymbolVftable.get_paths_by_offset`` ``offset`` | ``msvc_rtti.py:1994`` | The real locator reads the offset; a vftable that only a symbol names has no base class array to read it from, and the signature is the one the renderers call. |
| ``SymbolVftable.get_owner_name`` ``vftables`` | ``msvc_rtti.py:2000`` | The real locator is handed the vftable list to choose from; here the symbol already names the owning class, so there is nothing to choose. |
| ``filter_action_t.activate`` ``ctx`` | ``pci_chooser.py:57`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``filter_action_t.update`` ``ctx`` | ``pci_chooser.py:66`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``export_action_t.activate`` ``ctx`` | ``pci_chooser.py:115`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``export_action_t.update`` ``ctx`` | ``pci_chooser.py:137`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``pci_form_t.OnFormChange`` ``fid`` | ``pci_config_form.py:59`` | The form API passes the field id; the two rules of this form -- the answers of the last run, and what "report only" hides -- do not depend on which field changed. |
| ``port_action_t.activate`` ``ctx`` | ``pci_port.py:2913`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``port_action_t.update`` ``ctx`` | ``pci_port.py:2922`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``pci_plugin_t.exec_pci_action.activate`` ``ctx`` | ``pyclassinformer_plugin.py:565`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``pci_plugin_t.exec_pci_action.update`` ``ctx`` | ``pyclassinformer_plugin.py:570`` | ``action_handler_t.activate()``/``update()`` are handed the context of the widget the action was invoked from (kernwin.hpp:5030, :5042); none of these actions asks the widget anything, so the context is not read. |
| ``pci_plugmod_t.run`` ``arg`` | ``pyclassinformer_plugin.py:1093`` | ``plugmod_t.run()`` is IDA's plugin entry (py_idaapi.py:470) and this plugin takes no argument: the options come from its dialog. |

### 9.3 The comments that admit something

| Finding | Where | Why it is the right answer |
| --- | --- | --- |
| ``The version might have a bug`` | ``get_func_colors.py:55`` | The comment records a behaviour of IDA 9.3 seen from outside -- `get_chooser_rows()` with `GCRF_ALL` crashing on some chooser states -- and the code guards against it rather than reproducing it: an empty first row means "do not ask for all rows".  Whether 9.3 crashes, and whether row 0 is empty when it does, is not written down anywhere in the SDK; the guard costs one extra call on a chooser whose first row is empty and is kept for every version, which is the safe direction. |
| ``sometimes, a function is not form`` | ``method_classifier.py:178`` | A vftable slot can hold an address IDA has no function at -- a pure virtual placeholder, a jump into the middle of one, a slot the linker left empty -- so the code asks `ida_funcs.add_func()` and skips the slot, with a sentence, when that is refused (round 43).  "Sometimes" is the whole claim, and a test builds a slot that is not a function. |
| ``-- a name prefix is a`` | ``method_classifier.py:275`` | A name prefix is not a class prefix: the sentence is about the *kind* of a function's name, and the database is asked -- `name_kind()` (bytes.hpp:927/933/943) -- whether the name at the function's start is IDA's own, the prefix being the fallback for a database that cannot be asked.  That guess was written down twice, seven prefixes in the port and three here, so on an IDA too old to answer the two modules disagreed about the same name in both directions: IDA's own `thunk_140001020` was kept while the port counted it as IDA's, and a name somebody wrote, `unknown_thing`, was renamed because `unknown_` is wider than `unknown_libname_`.  One list now (`ida_compat.AUTO_NAME_PREFIXES`, round 266), entered from both sides by `test_ui.py` and `test_ida_compat.py`.  No class is guessed from a prefix anywhere: this row said one was, from the longest prefix a symbol has, until round 209. |
| ``a name here would be a`` | ``method_classifier.py:571`` | A name is a guess when no class owns the function: a function that writes the vftables of two classes where neither is a base of the other is not a constructor of either, so no name is written and the run counts the ones it left alone (round 233, `test_ui.py` builds both cases). |
| ``the count above may be *long*:`` | ``msvc_rtti.py:243`` | The slot count of a vftable whose end the walk could not find may be long; the count is not hidden -- ``walk_stopped`` and ``structure_check_failed`` travel with the row and say so. |
| ``vftable ends, so the slots of`` | ``msvc_rtti.py:244`` | The same admission in its second line: the slots of the next structure may be in the list, which is what the report says. |
| ``Sometimes, mdisp value is not included`` | ``msvc_rtti.py:1231`` | The vftable's COL offset and the base class array's `mdisp` disagree for single inheritance and for multiple inheritance with one vftable; ``fix_offset()`` states both cases and reads the offset from the array, which is what a class with virtual bases shows in a real binary.  Row 9.88(e) is where a real database settles it. |
| ``may be this is a bug`` | ``msvc_rtti.py:2236`` | IDA accepts a structure type and does not apply it: the parse waits, applies the structs again and reports nothing, and row 9.89 is where a real run says which of the two passes is refused. |
| ``window shows, which may be a`` | ``pci_chooser.py:274`` | The list may show a subset of the rows after a filter; that is what the filter does, and the chooser's own size callback answers the filtered count. |
| ``the numbers of a row that`` | ``pci_port.py:136`` | The addresses of a row that a whole list does not have: ``walk_stopped_at`` and ``end_check_failed_at`` are ``null`` when neither stopped, which ``document_problem()`` accepts -- the two reasons a list is not whole. |
| ``what a name this tool composes`` | ``pci_port.py:583`` | "May be made of" is the set a name this tool composes is allowed to use (``is_identifier()``), not a doubt about it. |
| ``slots after it may belong to`` | ``pci_port.py:981`` | The admission of ``end_check_text()`` in the file that now carries the same fact: a list whose end check raised may run into the next structure, which is why ``complete`` is false for that reason and ``end_check_failed_at`` names the slot (round 272). |
| ``may belong to the next structure.`` | ``pci_port.py:1322`` | "A vftable's slots may belong to the next structure" is a fact about a vftable whose end the walk could not find, and the row carries ``walk_stopped`` for it. |
| ``slots), but one of its base`` | ``pci_port.py:1712`` | "One of its base classes may be a sub-class the older name does not know" is why the port asks the class name before the slot count; the two tiers are the answer. |
| ````structure_check_failed`` says that the method lists`` | ``pci_report.py:53`` | The report says itself that a method list may be too long: the key is in every row that walked past a vftable's end. |
| ``says which, so the row itself`` | ``pci_utils.py:372`` | The same key, read the other way: the row cannot say its list may be long without it, so the sentence is the answer and not a doubt. |
| ``the Functions subview freezes. I think`` | ``pyclassinformer.py:149`` | A report from using the plugin, not a claim about the SDK: on IDA 9.0 a tree widget docked straight into the Functions tab froze the tab behind it, so the load creates the widget floating and docks it afterwards, each step guarded on its own.  `set_dock_pos()` answers "success" (kernwin.hpp:5493) and the answer is read (round 141); a version that does not freeze loses one call, a version that does is not frozen.  Row 9.81 is the load that would see either. |

### 9.4 The literals that bound a run

| Finding | Where | Why it is the right answer |
| --- | --- | --- |
| ``_create_struct_typeinf`` ``msize == 4`` | ``ida_compat.py:1058`` | A 4-byte member is an ``int`` and a wider one a ``__int64``: ``msize`` comes from the same table ``compute_layout()`` reads, so the 4 is a reading of that table and not a second decision. |
| ``fallback_type_name`` ``len(s) > 3`` | ``msvc_rtti.py:940`` | The shortest mangled name that still has one: ``?A`` (the kind) plus a character, so ``.?AVX`` is the first worth stripping and anything shorter is left as it is rather than turned into an empty name. |
| ``slot_signature`` ``len(signature) > 3`` | ``pci_port.py:803`` | ``@Z`` is the terminator alone and says nothing about the method, while the shortest real signature (``@UEAAXXZ``) is eight: the 3 is the boundary the comment above the line explains, and the empty answer means "cannot tell". |
| ``describe_unmatched`` ``argument limit`` | ``pci_port.py:2020`` | How many unmatched names one sentence lists; at the bound the line says how many are left out (``and N more``). |
| ``format_counters`` ``len(entry) > 2`` | ``pci_port.py:2700`` | A counter row is ``(key, singular, many)``: three parts is the shape this module writes, and a two-part row has one spelling for both counts rather than a missing one. |
| ``get_offset_ptr`` ``off_size == 8`` | ``pci_utils.py:194`` | The same reading for a 64-bit segment: eight bytes, ``get_qword()``. |
| ``get_offset_ptr`` ``off_size == 4`` | ``pci_utils.py:196`` | The same reading for a 32-bit segment: four bytes, ``get_dword()``. |
| ``get_offset_ptr`` ``off_size == 2`` | ``pci_utils.py:198`` | ``off_size`` is ``1 << (bitness + 1)``, so 2 is a 16-bit segment and its offset is a word -- the width is read off the segment and not chosen here (segment.hpp:228-232: 0=16bit, 1=32bit, 2=64bit). |
| ``get_vtbl_methods`` ``argument max_entries`` | ``pci_utils.py:279`` | The slots read from one vftable; at the bound the walk stops and the report line says "cut at 8192 slots". |
| ``utils.__init__`` ``seg0.bitness == 2`` | ``pci_utils.py:406`` | The SDK's own ``is_64bit`` is exactly this test -- ``return bitness_ == 2`` (segment.hpp:232) -- so the 2 is the header's numbering (0=16bit, 1=32bit, 2=64bit, :228-232) and not a count of bytes. |
| ``utils.get_strlit`` ``argument max_len`` | ``pci_utils.py:518`` | The bytes of one mangled class name; at the bound the string is not returned and the warning says how long it was. |
| ``utils.get_strlen`` ``argument max_len`` | ``pci_utils.py:558`` | The same bound for the length, and the same warning. |
| ``_import_qt`` ``ida_sdk_version() < 920`` | ``qtutils.py:60`` | IDA 9.2 is where PySide6 arrived, so it decides which binding is tried first; §5 has the row, because the same number is the one the ImportError fallback is ordered by. |
| ``get_qver`` ``len(parts) < 2`` | ``qtutils.py:80`` | A Qt version has at least two numbers and Qt's ``qVersion`` may write one ("5"), so the second is padded with 0 instead of raising an ``IndexError`` on the tuple this function promises. |
| ``get_widget`` ``argument max_try`` | ``qtutils.py:85`` | How many parents are walked up a widget; at the bound the caller gets ``None``, which "the widget is not there" already means. |
| ``get_qmain_window`` ``argument max_try`` | ``qtutils.py:106`` | The same walk to the main window, with the same answer at the bound. |
| ``dark_mode_checker_t._is_dark_mode`` ``argument threshold`` | ``qtutils.py:285`` | A brightness threshold, not a bound on anything the database says: a colour whose three channels are all below it is the dark one. |
| ``pci_plugin_t.put_the_entries_back`` ``argument attempts`` | ``pyclassinformer_plugin.py:619`` | How often the entries of a load that IDA did not draw are put back; a pass that leaves the same count ends the loop early, and a step that raises is said once. |

### 9.5 The words that travel between functions

| Finding | Where | Why it is the right answer |
| --- | --- | --- |
| ``'said'`` | ``get_func_colors.py:30`` | The key each module's own ``SaidOnce`` holds -- every one of the five is that module's set, so the word cannot collide across modules, and the test of the one-line warning is what holds each end. |
| ``'lib'`` | ``mc_tree.py:299`` | ``library_state()`` answers it (msvc_rtti.py:778-780) and the summary, the tree and the report read the same word back; ``test_rtti`` and ``test_report`` hold both ends. |
| ``'user'`` | ``msvc_rtti.py:228`` | ``library_state()`` answers it (msvc_rtti.py:780) and ``ida_compat`` asks the same word of a name's source (ida_compat.py:551): two vocabularies that share it, kept apart by which function answers. |
| ``'limit'`` | ``msvc_rtti.py:577`` | The reason ``walk_stopped()`` records when the slot walk hit ``max_entries``, and the key of the counter ``{"no_code": n, "limit": n}`` (msvc_rtti.py:732-742) that ``structure_check_failed`` is built from. |
| ``'class'`` | ``pci_port.py:431`` | ``class_path_kind()``'s answer for a name path that names a class, which is what decides the two tiers of a match (pci_port.py:417, :500, :1692). |
| ``'other_signature'`` | ``pci_port.py:2435`` | The verdict of ``_rename_verdict()`` (pci_port.py:2303-2324), the counter of ``_failed()`` and the key of ``refusal_sentence()``: one word for one refusal, and the test that counts it holds all three (round 184: this row named a ``_verdict`` that no module has). |
| ``'renamed'`` | ``pci_port.py:2591`` | The verdict, the counter and the label of ``COUNTER_TEXT`` (pci_port.py:2648) -- ``format_counters()`` prints the label, so the two are one word by test. |
| ``'no qt'`` | ``pyclassinformer_plugin.py:364`` | ``entries_not_drawn()``'s answer for a session with no Qt (pyclassinformer_plugin.py:606-613), and the default of ``say_the_entries_were_attached_again()``: the reload of a plugin in idalib is the case both mean (round 184: this row named a ``menu_state`` that no module has). |
| ``'read'`` | ``pyclassinformer_plugin.py:799`` | ``entries_not_drawn()``'s answer for a menu it could read (pyclassinformer_plugin.py:600-617), and the key ``pci_config._said_once("read", path)`` uses -- the same word in two vocabularies, and neither reads the other's set (round 184: this row named a ``menu_state`` that no module has). |

### 9.6 The definitions no line of the package reads

| Finding | Where | Why it is the right answer |
| --- | --- | --- |
| ``SaidOnce.__contains__`` | ``ida_compat.py:83`` | Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), ``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``) and the garbage collector (the two ``__del__``). |
| ``SaidOnce.__len__`` | ``ida_compat.py:94`` | Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), ``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``) and the garbage collector (the two ``__del__``). |
| ``has_module`` | ``ida_compat.py:199`` | The seam a script asks whether an IDAPython module is there, so that it can take the other path itself; `test_ida_compat` is its caller here. |
| ``StructInfo.__repr__`` | ``ida_compat.py:257`` | Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), ``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``) and the garbage collector (the two ``__del__``). |
| ``get_struct_tid`` | ``ida_compat.py:1342`` | The one answer to "which type id has this structure", so that two callers cannot disagree about it; the tests are the caller in this package. |
| ``my_dirspec_t.get_inode`` | ``mc_tree.py:133`` | A ``dirtree_t`` callback: the tree IDA built calls it by name (dirtree.hpp:314 is the class), and the table above says what the empty answer means. |
| ``my_dirspec_t.get_attrs`` | ``mc_tree.py:142`` | A ``dirtree_t`` callback: the tree IDA built calls it by name (dirtree.hpp:314 is the class), and the table above says what the empty answer means. |
| ``my_dirspec_t.unlink_inode`` | ``mc_tree.py:155`` | A ``dirtree_t`` callback: the tree IDA built calls it by name (dirtree.hpp:314 is the class), and the table above says what the empty answer means. |
| ``mc_tree_t.OnInit`` | ``mc_tree.py:450`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnGetSize`` | ``mc_tree.py:454`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnGetLine`` | ``mc_tree.py:457`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnSelectLine`` | ``mc_tree.py:461`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnGetEA`` | ``mc_tree.py:470`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnGetLineAttr`` | ``mc_tree.py:473`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnInsertLine`` | ``mc_tree.py:483`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnDeleteLine`` | ``mc_tree.py:496`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnEditLine`` | ``mc_tree.py:504`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnSelectionChange`` | ``mc_tree.py:516`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnRefresh`` | ``mc_tree.py:536`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``mc_tree_t.OnGetDirTree`` | ``mc_tree.py:546`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``find_symbol_vftables`` | ``msvc_rtti.py:889`` | The seam `test_symbols` drives the whole PDB-only path through: a vftable that only a symbol names has no RTTI to find it by. |
| ``filter_action_t.activate`` | ``pci_chooser.py:57`` | ``action_handler_t.activate()`` is called by IDA when the action is invoked (kernwin.hpp:5030), and the context it is handed is the one the table above says is not read. |
| ``export_action_t.activate`` | ``pci_chooser.py:115`` | ``action_handler_t.activate()`` is called by IDA when the action is invoked (kernwin.hpp:5030), and the context it is handed is the one the table above says is not read. |
| ``pci_chooser_t.get_hierarychy`` | ``pci_chooser.py:327`` | One of the two helpers that carry their historical spelling so that a caller written against an older release still works; `test_backwards_compatible_helpers` covers both. |
| ``pci_chooser_t.get_hierarychy_order`` | ``pci_chooser.py:330`` | The second of the two historical spellings, covered by the same test as the first. |
| ``pci_chooser_t.OnInit`` | ``pci_chooser.py:336`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``pci_chooser_t.OnGetSize`` | ``pci_chooser.py:339`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``pci_chooser_t.OnGetLine`` | ``pci_chooser.py:350`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``pci_chooser_t.OnSelectLine`` | ``pci_chooser.py:357`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``pci_chooser_t.OnGetEA`` | ``pci_chooser.py:363`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``pci_chooser_t.OnGetLineAttr`` | ``pci_chooser.py:366`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``pci_chooser_t.OnPopup`` | ``pci_chooser.py:373`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``pci_chooser_t.OnClose`` | ``pci_chooser.py:410`` | The ``chooser_t`` callback of that name: IDA calls it, no line of this code does (py_kernwin_choose.py:281-418 is the class of them), and the tests call the same methods to hold the answers they give. |
| ``build_document`` | ``pci_port.py:1049`` | A documented seam: the port file of a result as JSON text, which a script can write without the dialog; `test_port` is its caller. |
| ``port_action_t.activate`` | ``pci_port.py:2913`` | ``action_handler_t.activate()`` is called by IDA when the action is invoked (kernwin.hpp:5030), and the context it is handed is the one the table above says is not read. |
| ``segment_view.as_tuple`` | ``pci_utils.py:56`` | The tuple a caller unpacks when it wants the four numbers of a segment without the object; `test_search_area` is its caller. |
| ``segment_view.__repr__`` | ``pci_utils.py:60`` | Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), ``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``) and the garbage collector (the two ``__del__``). |
| ``utils.get_strlen`` | ``pci_utils.py:558`` | The length of a string without reading it, which is what the report does; `test_utils` is the caller here. |
| ``utils.is_vtable`` | ``pci_utils.py:564`` | The question "is this address a vftable" as one call, for a script that has an address and not a parse; `test_utils` holds its two answers. |
| ``parse_rtti`` | ``pyclassinformer.py:55`` | A documented seam: "the entry point for scripts that only need the parsing result", reached in this tree by `test_ui`. |
| ``can_use_qt`` | ``qtutils.py:70`` | A one line wrapper of ``_import_qt() is not None`` that nothing in the plugin calls, and this row is the whole of its documentation: it is kept because deleting it deletes the only check that a session without Qt answers ``False``. |
| ``get_qver`` | ``qtutils.py:74`` | The same shape: the Qt version as two numbers, called by nothing in the plugin, documented nowhere but here, and kept because its two answers -- ``(0, 0)`` without Qt, the binding's version with it -- are the only check of the parsing. |
| ``get_widget`` | ``qtutils.py:85`` | The walk up the parent chain that `get_qmain_window()` was cut from; `test_qtutils` drives it with `max_try=1/2/3`, which is how the bound of §5 is held. |
| ``enable_toolbar_t.ready_to_run`` | ``qtutils.py:244`` | ``ui_ready_to_run`` -- ``all UI elements have been initialized`` (kernwin.hpp:666) -- is the moment the toolbar can be shown, which is the whole reason this hook exists. |
| ``enable_toolbar_t.__del__`` | ``qtutils.py:255`` | Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), ``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``) and the garbage collector (the two ``__del__``). |
| ``report_menu_entries`` | ``pyclassinformer_plugin.py:263`` | The function a user runs from the console to see where the entries went: `docs/real-ida-checks.md` row 9.70 tells them to paste it, so it is a seam and not dead code. |
| ``repair_menu`` | ``pyclassinformer_plugin.py:317`` | The half of that report a user can act on: it puts back what is not in the menu, and the row that asks a real IDA to check the answer is 9.70 as well. |
| ``_entry_watch_t.__call__`` | ``pyclassinformer_plugin.py:481`` | Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), ``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``) and the garbage collector (the two ``__del__``). |
| ``pci_plugin_t.exec_pci_action.activate`` | ``pyclassinformer_plugin.py:565`` | ``action_handler_t.activate()`` is called by IDA when the action is invoked (kernwin.hpp:5030), and the context it is handed is the one the table above says is not read. |
| ``pci_plugin_t.register_icon.updated_actions`` | ``pyclassinformer_plugin.py:898`` | ``ui_updated_actions`` -- ``IDA is done updating actions`` (kernwin.hpp:876) -- is the hook that sets the icon, and round 165 gave it the line it says when the icon cannot be set. |
| ``pci_plugmod_t.__del__`` | ``pyclassinformer_plugin.py:1085`` | Python calls it, not a line of the code: ``in`` and ``len()`` (SaidOnce), ``repr()`` (the two views), the timer registry (``_entry_watch_t.__call__``) and the garbage collector (the two ``__del__``). |
| ``PLUGIN_ENTRY`` | ``pyclassinformer_plugin.py:1185`` | IDA's entry point, looked up by name when the file is loaded (py_idaapi.py:466 is the shape of it); `test_port` and `test_ui` call it to load and unload the plugin. |

```text
bodies: 12 findings, 12 on the list, 0 unaccounted
parameters: 16 findings, 16 on the list, 0 unaccounted
comments: 17 findings, 17 on the list, 0 unaccounted
literals: 18 findings, 18 on the list, 0 unaccounted
strings: 9 findings, 9 on the list, 0 unaccounted
reach: 52 findings, 52 on the list, 0 unaccounted
```

<!-- inventory_check:end -->

What the six walks do **not** cover is on purpose, and §1 to §6 say where: the
call graph (§4, and the hygiene rule that a name nothing reads fails the suite)
and the literals that name a fact of the format rather than a bound (§5).

The coverage the columns of §3, §7 and §10 are measured from can be taken
without IDA:

```bash
python3 -m coverage run --branch \
    --source=pyclassinformer,pyclassinformer_plugin \
    -m unittest discover -s tests
python3 -m coverage json -o /tmp/cov.json          # the numbers of §7
```

and the never-run handlers are the `except` handlers whose body lines have no
hit in that JSON -- 6 of them, none silent, and the silent ones are each on the
list of `tests/test_silent_handlers.py` with a category (that walk reads
`pyclassinformer_plugin.py` as well since round 165, so the file IDA loads is
not a blind spot of the list anymore).  Round 169 took the number from 15 to 10
and the silent ones from 9 to 4: one handler could not be entered by anything
(the `try` around `data.decode("utf-8", "replace")`, which cannot raise, so it
was removed), two answer an old IDA's folder tree and are now entered by loading
`method_classifier.py` again without `ida_dirtree` and without `find_entry()`,
and two are the last steps of the teardown (a step that raises, and an icon that
`free_custom_icon()` refuses).  Round 170 took the last three silent ones -- the
`_menus()` walk of `qtutils.py`, entered by making a stand-in `QApplication`
raise from `instance()`, from `allWidgets()` and from a widget's `__class__` --
and what is left is what the §7 column says: six handlers no run enters, and
none of them silent -- the count last moved at round 183, when the last silent
one was entered.  A handler that can be entered is not a handler whose answer
is known: the `get_32bit()` read of a locator, which the mock cannot fail, is
row 9.91 of `docs/real-ida-checks.md` whatever the coverage says.

## 10. The branches a run has not taken

Statement coverage says which lines never ran; it says nothing about the *other
half* of a condition that only ever went one way -- a `try` that never raised, a
name that always started with its prefix, a type that was always a structure.

Round 193 measured that side with `coverage run --branch` and wrote the table by
hand.  Round 197 found that the hand-written table had drifted -- it still said
145 half-taken branches, and three modules' numbers, where the tree had 142 --
so the table is written by a command now, the way the counts above it are:

```bash
python3 -m coverage run --branch --source=pyclassinformer,pyclassinformer_plugin \
    --data-file=/tmp/cov.dat tests/run_tests.py
python3 -m coverage json --data-file=/tmp/cov.dat -o /tmp/cov.json
python3 tools/inventory_check.py branches --coverage /tmp/cov.json --update
```

The third column is the one the section is really about: an arc that *lands* on
a line no run executed is a body nothing has entered, while an arc that lands on
a line another path did execute is a condition that only ever went one way.

<!-- branches:begin -- written by `inventory_check.py branches --update --coverage <json>`, checked by `inventory_check.py branches` -->

| Module | Lines no run executes | Half-taken branches | Of them, landing on a line no run executes |
| --- | --- | --- | --- |
| `dirtree_utils.py` | 0 | 0 | 0 |
| `get_func_colors.py` | 0 | 0 | 0 |
| `ida_compat.py` | 0 | 1 | 0 |
| `lib_classes_checker.py` | 0 | 0 | 0 |
| `mc_tree.py` | 0 | 0 | 0 |
| `method_classifier.py` | 0 | 0 | 0 |
| `msvc_rtti.py` | 0 | 8 | 0 |
| `pci_annotate.py` | 0 | 3 | 0 |
| `pci_chooser.py` | 0 | 1 | 0 |
| `pci_config.py` | 0 | 0 | 0 |
| `pci_config_form.py` | 0 | 1 | 0 |
| `pci_port.py` | 0 | 4 | 0 |
| `pci_report.py` | 0 | 0 | 0 |
| `pci_utils.py` | 0 | 3 | 0 |
| `pyclassinformer.py` | 0 | 0 | 0 |
| `qtutils.py` | 0 | 0 | 0 |
| `pyclassinformer_plugin.py` | 0 | 3 | 0 |
| **total** | **0** | **24** | **0** |

<!-- branches:end -->

Eleven were cheap and are gone (round 193), and each is a case a test can
build:

| Site | What took the other half |
| --- | --- |
| `ida_compat.py:721` | the entry an earlier load still had on the menu |
| `ida_compat.py:859` | a detach that worked and an attach that did not |
| `ida_compat.py:965` | the structure a second parse deletes |
| `ida_compat.py:1122` | a structure of the same name that does *not* match, which is why it is deleted rather than reused |
| `msvc_rtti.py:2270` | `CHD_VIRTINH`: a class with a virtual base |
| `msvc_rtti.py:2283` | `CHD_AMBIGUOUS`: a base reachable twice |
| `pci_utils.py:136` | an attribute `udm_t` will not take |
| `pci_utils.py:169` | `get_udt_details()` saying no after `find_udm()` named the index |
| `pci_utils.py:173` | the copy of the member the kernel did not fill in |
| `mc_tree.py:529` | the row IDA moved to another folder |
| `mc_tree.py:473` | the unwrap of `OnGetLineAttr`, which went with the lines it was made of |

`mc_tree_t` builds its chooser as `TREE_FLAGS | CH_ATTRS` and *not* `CH_MULTI`, so the row
it is asked about is an integer: the `isinstance(n, list)` unwrap of
`OnGetLineAttr` was two lines nothing could reach, and they went with the branch
they made -- the three callbacks of the *list* keep theirs, because that chooser
is multi-select (`pci_chooser.py:353`).

What is left was, until round 265, a paragraph: *the four sites named above are
what the rest look like*.  Round 265 measured that claim instead of repeating it,
and it was wrong in two ways.

The first is that the branches were not impositions of IDA at all.  A test for
seventeen of the fifty-one took a few lines each -- a chooser row with no colour
(the fallback replaced a colour it should have kept, and no test said so), a
widget that is not a `QMenu` in the list `allWidgets()` answers, `parse_rtti()`
handed a config, `method_list_counts()` handed a `u`, a verbose dump of a
vftable with no method and no caller, `render()` of a parse that found nothing, a
second export record of the wrong kind, a subobject whose path list is empty, the
two zero-argument reads of a vftable, three arguments of the port's own walks,
and a teardown in a session that never made the icon.  The paragraph had called
those "the answer to something that went wrong" or "the input the corpus does not
contain"; they were neither, and it kept them out of sight for seventy rounds.

The second is that the two kinds did not cover the thirty-four that are left.
The table below is one row per arc, written by the same command as the table
above, and its fourth column is what would take the other side:

* `database` -- a file whose shape the corpus does not have (a truncated locator,
  a base class array whose counts disagree, a vftable with two slots on one
  function, a database whose first segment is not `.text`);
* `guard` -- a line above it makes it impossible, and the row names that line;
* `call` -- an argument no line of the package passes, kept for a caller outside
  it;
* `ida` -- a version or a session the model is not (an IDA 7.4 that loads, a
  repair that never converges).

No row is a `refusal`.  The branches that were "IDA will not answer" had all
fallen to doubles that refuse by round 224, so the first of the two kinds the
section used to name has no member left -- and the section named it first.

<!-- branch-rows:begin -- written by `inventory_check.py branches --update --coverage <json>`, checked by `inventory_check.py branches --coverage <json>` -->

| Where | The line | The way not taken | Kind | What would take it |
| --- | --- | --- | --- | --- |
| `pyclassinformer/ida_compat.py:723` | `if registered:` | the arc to `:728` | guard | `registered` cannot be False here: the call at `:688` and the retry at `:710` are the only two places that set it, and `:713` returns for a False either of them leaves. |
| `pyclassinformer/msvc_rtti.py:647` | `if reason in reasons:` | the arc to `:645` | guard | `symbol_vftables_skipped()` writes one of two reasons and no third (`:2495`, `:2503`), so the loop cannot meet one it does not count; the `or "no reason recorded"` at `:655` is for a reason a later round adds. |
| `pyclassinformer/msvc_rtti.py:735` | `if reason in counts:` | the arc to `:731` | guard | `truncated_slots` is written with `no_code` or `limit` and no other word (`pci_utils.py:333-337`). |
| `pyclassinformer/msvc_rtti.py:1086` | `if fallback:` | the arc to `:1089` | database | A type descriptor shorter than four bytes: `fallback_type_name()` answers nothing for a name too short to strip (§9.4) and the shortest real mangled name is longer than that. |
| `pyclassinformer/msvc_rtti.py:1537` | `if reported is not None:` | the arc to `:1540` | call | `reported=None` is the default for a caller outside the parse: the parse passes the run's set (`:2074`). |
| `pyclassinformer/msvc_rtti.py:1650` | `if curr_path and processed[-1] == curr_path[-1].nb_cbs:` | the arc to `:1665` | guard | A path whose tail has not accounted for its own count yet: the loop only comes back to this line when `:1665` found the two equal, so the pop is always owed.  Until round 285 the counters were keyed by the count, and an array whose counts disagreed could come back here with an ancestor and a base sharing one counter -- that is the `KeyError` the counters per entry removed. |
| `pyclassinformer/msvc_rtti.py:2257` | `if col.td is not None:` | the arc to `:2259` | database | A locator with no type descriptor (`col.td is None`): the parse drops such a candidate. |
| `pyclassinformer/msvc_rtti.py:2259` | `if col.chd is not None:` | the arc to `:2255` | database | A locator with no hierarchy descriptor, for the same reason. |
| `pyclassinformer/msvc_rtti.py:2268` | `if bcd.td is not None:` | the arc to `:2264` | database | A base class descriptor whose type descriptor was rejected: the parse drops it, so it never reaches the eas table. |
| `pyclassinformer/pci_annotate.py:441` | `if col.tdea != ida_idaapi.BADADDR:` | the end of the function | database | A locator whose type descriptor pointer is `BADADDR`: the parse reports no such candidate. |
| `pyclassinformer/pci_annotate.py:468` | `if col.chdea != ida_idaapi.BADADDR:` | the arc to `:486` | database | A hierarchy descriptor that is there and whose address is `BADADDR`. |
| `pyclassinformer/pci_annotate.py:476` | `if col.bcaea != ida_idaapi.BADADDR:` | the arc to `:478` | database | A hierarchy descriptor without a base class array, in one the parser accepted. |
| `pyclassinformer/pci_chooser.py:236` | `if what in known:` | the arc to `:235` | guard | `POPUP_PORT_ORDER` and `PORT_ACTIONS` hold the same three entries, and since round 265 a test says so; a drift fails the suite before the menu can lose an entry. |
| `pyclassinformer/pci_config_form.py:107` | `if self.opened_with is not None:` | the arc to `:101` | guard | `opened_with` is filled at `:64` before the only caller of this method (`OnFormChange`) can reach it. |
| `pyclassinformer/pci_port.py:1174` | `if name and name not in names:` | the arc to `:1172` | database | A port file whose hierarchy entry has no class name -- a damaged file, which `document_problem()` refuses before this walk reads it. |
| `pyclassinformer/pci_port.py:1176` | `if names:` | the arc to `:1169` | database | A path whose every entry has no class name. |
| `pyclassinformer/pci_port.py:1705` | `if mangled and mangled != tname:` | the arc to `:1714` | database | A vftable whose mangled name is empty or is its own class name: a vftable only a symbol names has no type descriptor name. |
| `pyclassinformer/pci_port.py:1844` | `if u is None:` | the arc to `:1846` | call | `plan(document, result, u=None)`: every caller in the package passes the run's `utils`. |
| `pyclassinformer/pci_utils.py:487` | `if rl is None:` | the arc to `:489` | call | `valid_ptr(ea, rl)`: no line of the package passes `rl`. |
| `pyclassinformer/pci_utils.py:680` | `if same_td or same_chd:` | the arc to `:671` | database | A vftable among `vftables` that shares neither descriptor with this one, in the path that has no descriptors at all. |
| `pyclassinformer/pci_utils.py:693` | `if other is not None:` | the arc to `:691` | database | An address two xref lists share that no locator of the result sits at. |
| `pyclassinformer_plugin.py:235` | `if answer is not None:` | the arc to `:239` | ida | A session where `create_menu()` recorded no answer: the name is written at `:828` only when the menu was made. |
| `pyclassinformer_plugin.py:641` | `for _attempt in range(attempts):` | the arc to `:659` | ida | A session whose repair shrinks the missing list on every pass and never empties it: the loop then ends on its count and not on its break. |
| `pyclassinformer_plugin.py:1035` | `if g_plugmod_flag:` | the arc to `:1037` | ida | An IDA 7.4 -- no `PLUGIN_MULTI` -- whose `init()` runs: the suite reloads the module without the flag in one test and does not load it there. |
| **24** | | | 12 database, 6 guard, 3 call, 3 ida | |

<!-- branch-rows:end -->

The command refuses in both directions: a half-taken branch with no row fails,
and a row whose branch is gone fails, so the table can neither outlive the code
it describes nor leave a branch a later round adds without a name.  Most of the
`database` rows are a fixture a later round could build -- that is the honest
part of the list, and it is a list now and not a sentence.

The number is a measurement and not a promise -- it moves when the code does,
which is why §7 has a column for it -- and the command is the one at the end of
this file with `--branch`, then:

```bash
python3 -m coverage json -o /tmp/cov.json
python3 - <<'EOF'
import json
d = json.load(open("/tmp/cov.json"))
print(d["totals"]["num_branches"], d["totals"]["num_partial_branches"])
EOF
```

The total is what that prints for this tree, and both tables are compared with
the run that prints it: `branches` checks the two blocks, `--update` writes them,
a module it does not know about is a row it cannot print, and a branch whose line
moved is an entry of `BRANCH_ANSWERS` that no arc needs -- which is a failure,
not a stale row.

## 11. The names defined in two modules

A duplicate is not a bug in itself -- `OnGetEA` answers the same thing in both
choosers because it is the same question -- but a *function* written twice is a
promise written twice, and the promises in this tree had drifted from the code.
The census is the syntax tree, not a reading:

```bash
python3 - <<'EOF'
import ast, glob, hashlib, collections
bodies = collections.defaultdict(list)
for path in sorted(glob.glob("pyclassinformer/*.py")) + ["pyclassinformer_plugin.py"]:
    for node in ast.walk(ast.parse(open(path, encoding="utf-8").read())):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                body = body[1:]                     # the docstring is not the body
            key = (node.name, hashlib.sha1("".join(ast.dump(b) for b in body).encode()).hexdigest())
            bodies[key].append(path)
for (name, _digest), paths in sorted(bodies.items()):
    if len({p for p in paths}) > 1:
        print(name, paths)
EOF
```

On this tree it prints three names: `OnGetEA` (`mc_tree.py` and
`pci_chooser.py`), `_count` (`pci_annotate.py` and `pci_port.py`) and `update`
(`pci_chooser.py`, `pci_port.py` and the plugin).  Before round 194 it printed
six, and the three that went are the three that cost something -- each was the
same *function* twice, not the same answer to the same question:

| Duplicate | What it cost | Where it is now |
| --- | --- | --- |
| the two `_jump` bodies | each copy had its own "said once" record, so one database could print the refused-jump warning twice -- the tree and the list would each say it once, which is not "once" (row 9.56 of `docs/real-ida-checks.md` promises once) | `ida_compat.jump_to_and_say()`, one `JUMP_SAID` record for both windows |
| the two `chcol` bodies | the list's copy said "see `mc_tree.chcol`" instead of using it, so a fix to one was a fix to half the columns | `ida_compat.chcol()`; both choosers name it |
| the two `is_a_version` bodies | `tests/test_port_file_checks.py` said "the one place that rule is written" a round before this one, and the rule was in two files | `pci_config.is_a_version()`; `pci_port` names it |
| `OnGetEA()`, `update()`, `_count()` | nothing: the same answer to the same question | left alone, and this table is the sentence §4 asks for |

The walk is `inventory_check.py`'s now (`duplicate_bodies()`), run by `check`,
and the three names above are `DUPLICATES_NAMED`: a fourth function written twice
is a red gate that names it, and a name the paragraph keeps after the code has
become one copy again is red too.  The heredoc stays because a reader who wants
to see the rule can still read it.

The lesson is in the shape of the three that *did* cost something: in every case
a sentence somewhere already said the code had one copy -- "said once", "see
mc_tree.chcol", "the one place that rule is written".  A duplicate survives as
long as nobody reads the promise, so the promise is what to check a duplicate
against, and the walk above is how to find the next one.

## 12. The statements no run executes

§7 has counted them since round 163 and §10's prose argued what *kind* of thing
they are, but no list named them.  A count is not an answer to "which code has
no run taken it": the number holds a line that is dead and a line that is a test
nobody wrote, and one sentence ("the answer to something that went wrong") says
the same thing about both.

The list was written, and the argument with it, and the list is now **empty**:
every statement of the package and of the plugin file executes in some run of the
suite.  Four words fell, one a round, and each fell to work rather than to an
argument (see §8):

* `refusal` (five lines, "IDA will not answer and the double cannot make it not
  answer") fell to a double that refuses -- a demangler that answers, a name
  function that refuses, a `func_start()` that raises, a member kind the legacy
  backend does not write (round 221).
* `second` (two lines, "the caller already checked") was code no document can
  reach and was **removed** (round 221).
* `input` (seven lines, "a database the corpus does not contain") fell to a
  database that can be written: a type descriptor whose name bytes are the NULL
  byte or are not a mangling, a locator over such a descriptor, a section no
  longer than a pointer, a base class array whose path names another vftable, a
  preview of a plan carrying a hierarchy comment (round 222).  The two lines it
  also held that no test could reach were not inputs at all -- `if not mangled:
  return` could not run, because `get_strlit()` answers `None` where a string is
  empty and never `""` -- and were removed.
* `guard` (four lines, "a line that runs where a test cannot be") fell to a test
  standing where IDA stands (round 224): the script file executed with
  `__name__ == "__main__"` -- which is what `idat -S"pyclassinformer/pyclassinformer.py"`
  does, and it runs a whole analysis and writes its comments -- and three lines
  of the plugin: `pci_plugin_t.run()`, `pci_plugmod_t.run()`, and the
  `script_dir` fallback taken when the folder beside the plugin file is not
  there, which is the layout IDA installs.  `tests/test_the_two_ways_in.py` is
  those four tests.

The lesson of the four rounds is one sentence: "a test cannot reach this" was
never a fact about the code, it was a fact about where the test stood.  A double
can refuse, a database can be written, and a test can stand where the kernel
stands.

The table is a command's, the way §7's and §10's are -- it is written by
`inventory_check.py missed --update --coverage <json>` and compared with the next
run's JSON by the same command without `--update`, so a line that a round covers
leaves the table, and a line that no run enters cannot appear in it without
saying which function it is in -- and now without saying *why* it is not
executed, in a `Why` column the command refuses to leave empty.

<!-- missed:begin -- written by `inventory_check.py missed --update --coverage <json>`, checked by `inventory_check.py missed` -->

| Line | In | The statement | Why |
| --- | --- | --- | --- |
| | | | nothing: every statement runs |
| **0** | | | |

<!-- missed:end -->

## 13. The names nothing in the SDK settles

The four lists above are the plugin's own account of what it does not know.  This
one is the SDK's: every name the model exposes or the plugin calls that the
official 9.5 SDK does not settle, which the comparison of
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md) can only *explain*
rather than check.  There are three groups of them -- the callables the model
defines that no header, Python file or wrapper gives a signature to (`signatures`),
the names the model exposes that the SDK does not have (`surface`), and the
constants no header gives a number to (`constants`) -- and until round 231 each
printed its own count and its own rows, so no reader could see the whole of
"what is still unknown" and no gate could hold the three together.

The numbers are the three checks' own: **78 + 90 + 6 = 174**, and the reason
column is the one each check already gives.  A row is not a defect: a private
helper of the model, a Python protocol method, a record the model keeps for the
tests, a database class that only exists under `tests/mock_ida/` -- each is
something the SDK is right not to have, and what makes it safe is that it is
*listed*, with the reason, and that the list is a command's.

The fourth source, which no check had read until round 248, is the SDK's own
list of its Python API, `plugins/idapython/api_contents.brief` -- 18247 lines
of `module`, `module.name` and `module.Class.name`, generated by IDAPython's
build.  It names **37** of the 174, and each of those rows says which way it is:

| How the SDK names it | How many | What it says |
| --- | --- | --- |
| on the class the model has it in | **22** | the name and its class are the SDK's; no header or Python file gives it a signature |
| on the public base of a private class of the model | **9** | `_StdDirtree(dirtree_t)` implements `dirtree_t`'s methods, and the SDK lists them on `dirtree_t` |
| on another class of the module, and not on that base | **1** | the model's own `_StdDirtree.get_name()`: the SDK has `dirspec_t.get_name()`, which `dirtree_t` does not |
| on the `qvector` instantiation an SDK class derives from | **4** | round 249: `udt_type_data_t` derives from `udtmembervec_t`, a `qvector<udm_t>` (`typeinf.hpp:5598`, `:5600`), and `chooser_row_info_vec_t` is a `typedef qvector<chooser_row_info_t>` (`kernwin.hpp:3398`); `typeinf.i:378` and `kernwin.i:87` name those instantiations, whose own entries in the list have `__len__`, `__getitem__`, `append` -- and `__iter__`, which no list spells out, is what Python makes of `__getitem__` |
| by the SDK's own code using the class as the model does | **1** | `udt_type_data_t` is iterated by the package, and `swig/typeinf.i:477` iterates one -- the evidence that the model's `__iter__` is the SDK's answer |

The two tables below became the two lines' copies rather than a person's reading
of them in round 253: `check_contents_tables()` reads both (`| How the SDK names it |`
and `| What the name is |`), matches a row to a kind by the words the line prints
-- which is why "by the SDK's own code using the class as the model does" is the
`uses` row -- and refuses a count the line does not print, or a row that is no
longer there at all.  The tables were right when it was written; the point is
that nothing would have said otherwise.

The same question was put to the *other* group in round 251: all **90** of the
`surface` names -- the ones the model exposes and the SDK does not have -- were
searched in `api_contents.brief`, and **0** of them is there, so the group is
what it says it is and the fourth source settles none of it.

The other **137** are in nothing, and round 250 asked the tool to say what each
one *is* rather than leave four words to cover nine kinds of thing:

| What the name is | How many | One of them |
| --- | --- | --- |
| a private name of the model | **37** | `ida_name._is_valid_name()` |
| a `MOCK_` knob of the model | **26** | `Form.MOCK_compile()`, `_MOCK_Radio` |
| a record the model keeps for the tests | **25** | `ida_kernwin.MESSAGES`, `ASKED_FILES` |
| a member of a class the model defines | **20** | `Image.add_xref()`, `Form.DISABLED` |
| a constant the model owns | **12** | `ida_auto.WAIT_CALLS`, `image.KIND_CODE` |
| a Python protocol method | **10** | `segment_info_t.__repr__` |
| a function of the model | **6** | `structstore.get_by_tid()` |
| a module of the model | **1** | `structstore` itself |
| a class the model defines | **0** | none -- a class of its own is never in the list |

The classification is a rule and the model's own syntax tree, not a reading of
the names: `nothing_kinds()` in `tools/sdk_check.py` reads `tests/mock_ida/` and
asks whether a name is a class, a function, a record (a dict or a list at module
level), a constant, a module or a member of a class -- and a name no rule claims
is printed as `NOT ACCOUNTED FOR`, which is held at **0**.  A name that is
settled here is not settled *by signature* -- that is what the list is for --
but it is no longer a name the SDK has never heard of, and the citation in the
row is the line that says so.

<!-- unknowns:begin -- written by `sdk_check.py unknowns --update`, checked by `sdk_check.py unknowns` (run by `all`, and by the `sdk` job of CI) -->

| The name | Kind | Where the model has it | Why it is still unknown, and what the SDK names all the same |
| --- | --- | --- | --- |
| `ida_bytes._ea` | callable | `ida_bytes.py` line 47 | a private helper of the model: the name starts with `_` |
| `ida_bytes._kind` | callable | `ida_bytes.py` line 42 | a private helper of the model: the name starts with `_` |
| `ida_bytes.flags_t.__init__` | callable | `ida_bytes.py` line 29 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_bytes.flags_t.__int__` | callable | `ida_bytes.py` line 32 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_dirtree._StdDirtree.__init__` | callable | `ida_dirtree.py` line 180 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it; the SDK's own API contents lists `ida_dirtree.dirtree_t.__init__` (`api_contents.brief:5391`) |
| `ida_dirtree._StdDirtree._all_inodes` | callable | `ida_dirtree.py` line 188 | a private helper of the model: the name starts with `_` |
| `ida_dirtree._StdDirtree._children` | callable | `ida_dirtree.py` line 232 | a private helper of the model: the name starts with `_` |
| `ida_dirtree._StdDirtree._path` | callable | `ida_dirtree.py` line 192 | a private helper of the model: the name starts with `_` |
| `ida_dirtree._StdDirtree.chdir` | callable | `ida_dirtree.py` line 217 | a member of a private class of the model, `_StdDirtree`; the SDK's own API contents lists `ida_dirtree.dirtree_t.chdir` (`api_contents.brief:5395`) |
| `ida_dirtree._StdDirtree.find_entry` | callable | `ida_dirtree.py` line 201 | a member of a private class of the model, `_StdDirtree`; the SDK's own API contents lists `ida_dirtree.dirtree_t.find_entry` (`api_contents.brief:5397`) |
| `ida_dirtree._StdDirtree.get_abspath` | callable | `ida_dirtree.py` line 204 | a member of a private class of the model, `_StdDirtree`; the SDK's own API contents lists `ida_dirtree.dirtree_t.get_abspath` (`api_contents.brief:5401`) |
| `ida_dirtree._StdDirtree.get_name` | callable | `ida_dirtree.py` line 210 | the SDK documents this name, for another class of that module; the SDK's own API contents lists `ida_dirtree.dirspec_t.get_name` (`api_contents.brief:5303`), and the base this one implements, `dirtree_t`, has no such name |
| `ida_dirtree._StdDirtree.get_parent_cursor` | callable | `ida_dirtree.py` line 207 | a member of a private class of the model, `_StdDirtree`; the SDK's own API contents lists `ida_dirtree.dirtree_t.get_parent_cursor` (`api_contents.brief:5406`) |
| `ida_dirtree._StdDirtree.link` | callable | `ida_dirtree.py` line 220 | a member of a private class of the model, `_StdDirtree`; the SDK's own API contents lists `ida_dirtree.dirtree_t.link` (`api_contents.brief:5413`) |
| `ida_dirtree._StdDirtree.mkdir` | callable | `ida_dirtree.py` line 214 | a member of a private class of the model, `_StdDirtree`; the SDK's own API contents lists `ida_dirtree.dirtree_t.mkdir` (`api_contents.brief:5416`) |
| `ida_dirtree._StdDirtree.rename` | callable | `ida_dirtree.py` line 223 | the SDK documents this name, for another class of that module; the SDK's own API contents lists `ida_dirtree.dirtree_t.rename` (`api_contents.brief:5418`) |
| `ida_dirtree._StdDirtree.resolve_cursor` | callable | `ida_dirtree.py` line 251 | a member of a private class of the model, `_StdDirtree`; the SDK's own API contents lists `ida_dirtree.dirtree_t.resolve_cursor` (`api_contents.brief:5419`) |
| `ida_dirtree._norm` | callable | `ida_dirtree.py` line 65 | a private helper of the model: the name starts with `_` |
| `ida_dirtree.direntry_t.__init__` | callable | `ida_dirtree.py` line 34 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_dirtree.direntry_t.__init__` (`api_contents.brief:5260`); it stays on the list because the SDK states no signature for it |
| `ida_dirtree.dirspec_t.__init__` | callable | `ida_dirtree.py` line 58 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_dirtree.dirspec_t.__init__` (`api_contents.brief:5300`); it stays on the list because the SDK states no signature for it |
| `ida_dirtree.dirtree_cursor_t.__init__` | callable | `ida_dirtree.py` line 42 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_dirtree.dirtree_cursor_t.__init__` (`api_contents.brief:5341`); it stays on the list because the SDK states no signature for it |
| `ida_dirtree.dirtree_cursor_t.__repr__` | callable | `ida_dirtree.py` line 45 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_dirtree.dirtree_iterator_t.__init__` | callable | `ida_dirtree.py` line 52 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_dirtree.dirtree_iterator_t.__init__` (`api_contents.brief:5386`); it stays on the list because the SDK states no signature for it |
| `ida_dirtree.dirtree_t.__init__` | callable | `ida_dirtree.py` line 71 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_dirtree.dirtree_t.__init__` (`api_contents.brief:5391`); it stays on the list because the SDK states no signature for it |
| `ida_dirtree.dirtree_t._children` | callable | `ida_dirtree.py` line 122 | a private helper of the model: the name starts with `_` |
| `ida_funcs.func_t.__init__` | callable | `ida_funcs.py` line 35 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_funcs.func_t.__init__` (`api_contents.brief:6463`); it stays on the list because the SDK states no signature for it |
| `ida_funcs.func_t.__repr__` | callable | `ida_funcs.py` line 40 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_kernwin.Form.MOCK_check_compiled` | callable | `ida_kernwin.py` line 819 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin.Form.MOCK_check_form` | callable | `ida_kernwin.py` line 687 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin.Form.MOCK_compile` | callable | `ida_kernwin.py` line 784 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin.Form.MOCK_ids` | callable | `ida_kernwin.py` line 763 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin.Form._MOCK_check_group` | callable | `ida_kernwin.py` line 732 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin.Form._MOCK_spans` | callable | `ida_kernwin.py` line 808 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin.Form._MOCK_title` | callable | `ida_kernwin.py` line 846 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin.UI_Hooks.__init__` | callable | `ida_kernwin.py` line 415 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_kernwin.UI_Hooks.__init__` (`api_contents.brief:11017`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin.UI_Hooks.hook` | callable | `ida_kernwin.py` line 418 | the SDK's own API contents lists `ida_kernwin.UI_Hooks.hook` (`api_contents.brief:11034`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin.UI_Hooks.unhook` | callable | `ida_kernwin.py` line 422 | the SDK's own API contents lists `ida_kernwin.UI_Hooks.unhook` (`api_contents.brief:11051`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin._MOCK_Check.__init__` | callable | `ida_kernwin.py` line 638 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_kernwin._MOCK_Check.checked` | callable | `ida_kernwin.py` line 643 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin._MOCK_Check.checked` | callable | `ida_kernwin.py` line 647 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin._MOCK_Group.__init__` | callable | `ida_kernwin.py` line 607 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_kernwin._MOCK_Radio.__init__` | callable | `ida_kernwin.py` line 621 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_kernwin._MOCK_Radio.selected` | callable | `ida_kernwin.py` line 626 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin._MOCK_Radio.selected` | callable | `ida_kernwin.py` line 630 | a knob for the tests: `MOCK_`/`_MOCK_` in the name |
| `ida_kernwin._timer_t.__init__` | callable | `ida_kernwin.py` line 226 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_kernwin._timer_t.__repr__` | callable | `ida_kernwin.py` line 230 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_kernwin.action_desc_t.__init__` | callable | `ida_kernwin.py` line 349 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_kernwin.action_desc_t.__init__` (`api_contents.brief:11135`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin.chooser_item_attrs_t.__init__` | callable | `ida_kernwin.py` line 270 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_kernwin.chooser_item_attrs_t.__init__` (`api_contents.brief:11238`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin.chooser_row_info_t.__init__` | callable | `ida_kernwin.py` line 277 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_kernwin.chooser_row_info_t.__init__` (`api_contents.brief:11244`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin.chooser_row_info_vec_t.__init__` | callable | `ida_kernwin.py` line 324 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_kernwin.chooser_row_info_vec_t.__init__` (`api_contents.brief:11252`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin.chooser_row_info_vec_t.__iter__` | callable | `ida_kernwin.py` line 333 | a Python protocol method (``__x__``), which the language spells: the SDK's `chooser_row_info_vec_t` is a `qvector<chooser_row_info_t>` (`kernwin.hpp:3398`), the SDK exposes that instantiation as `chooser_row_info_vec_t` (`kernwin.i:87`), and its own list gives `chooser_row_info_vec_t.__getitem__` (`api_contents.brief:11251`) and `chooser_row_info_vec_t.__len__` (`api_contents.brief:11253`) and spells no `__iter__` -- Python iterates an object with `__getitem__` by index, which is what the model's `__iter__` does; it stays on the list because the SDK states no signature for it |
| `ida_kernwin.chooser_row_info_vec_t.clear` | callable | `ida_kernwin.py` line 330 | the SDK's own API contents lists `ida_kernwin.chooser_row_info_vec_t.clear` (`api_contents.brief:11262`); it stays on the list because the SDK states no signature for it |
| `ida_kernwin.chooser_row_info_vec_t.size` | callable | `ida_kernwin.py` line 327 | the SDK's own API contents lists `ida_kernwin.chooser_row_info_vec_t.size` (`api_contents.brief:11278`); it stays on the list because the SDK states no signature for it |
| `ida_nalt.opinfo_t.__init__` | callable | `ida_nalt.py` line 61 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_nalt.opinfo_t.__init__` (`api_contents.brief:13735`); it stays on the list because the SDK states no signature for it |
| `ida_nalt.refinfo_t.__init__` | callable | `ida_nalt.py` line 36 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_nalt.refinfo_t.__init__` (`api_contents.brief:13751`); it stays on the list because the SDK states no signature for it |
| `ida_name._auto_name` | callable | `ida_name.py` line 103 | a private helper of the model: the name starts with `_` |
| `ida_name._fix_name` | callable | `ida_name.py` line 84 | a private helper of the model: the name starts with `_` |
| `ida_name._free_variation` | callable | `ida_name.py` line 146 | a private helper of the model: the name starts with `_` |
| `ida_name._is_tail_byte` | callable | `ida_name.py` line 88 | a private helper of the model: the name starts with `_` |
| `ida_name._is_valid_name` | callable | `ida_name.py` line 58 | a private helper of the model: the name starts with `_` |
| `ida_segment.segment_info_t.__init__` | callable | `ida_segment.py` line 25 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_segment.segment_info_t.__init__` (`api_contents.brief:15231`); it stays on the list because the SDK states no signature for it |
| `ida_segment.segment_info_t.__repr__` | callable | `ida_segment.py` line 67 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_segment.segment_info_t._load` | callable | `ida_segment.py` line 35 | a private helper of the model: the name starts with `_` |
| `ida_typeinf._ptr_bytes` | callable | `ida_typeinf.py` line 103 | a private helper of the model: the name starts with `_` |
| `ida_typeinf.ptr_type_data_t.__init__` | callable | `ida_typeinf.py` line 134 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_typeinf.ptr_type_data_t.__init__` (`api_contents.brief:16635`); it stays on the list because the SDK states no signature for it |
| `ida_typeinf.tinfo_t.__repr__` | callable | `ida_typeinf.py` line 497 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_typeinf.tinfo_t.__repr__` (`api_contents.brief:16855`); it stays on the list because the SDK states no signature for it |
| `ida_typeinf.tinfo_t._copy_from` | callable | `ida_typeinf.py` line 208 | a private helper of the model: the name starts with `_` |
| `ida_typeinf.tinfo_t._load_entry` | callable | `ida_typeinf.py` line 451 | a private helper of the model: the name starts with `_` |
| `ida_typeinf.tinfo_t._parse_decl` | callable | `ida_typeinf.py` line 216 | a private helper of the model: the name starts with `_` |
| `ida_typeinf.udm_t.__repr__` | callable | `ida_typeinf.py` line 163 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `ida_typeinf.udt_type_data_t.__getitem__` | callable | `ida_typeinf.py` line 178 | a Python protocol method (``__x__``), which the language spells: the SDK's `udt_type_data_t` derives from `udtmembervec_t` (`typeinf.hpp:5600`), which is a `qvector<udm_t>` (`typeinf.hpp:5598`), the SDK exposes that instantiation as `udtmembervec_template_t` (`typeinf.i:378`), and its own list of the Python API has `udtmembervec_template_t.__getitem__` (`api_contents.brief:17338`); it stays on the list because the SDK states no signature for it |
| `ida_typeinf.udt_type_data_t.__init__` | callable | `ida_typeinf.py` line 169 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_typeinf.udt_type_data_t.__init__` (`api_contents.brief:17300`); it stays on the list because the SDK states no signature for it |
| `ida_typeinf.udt_type_data_t.__iter__` | callable | `ida_typeinf.py` line 175 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it; the SDK's own code uses one the way the model does (`swig/typeinf.i:477`) |
| `ida_typeinf.udt_type_data_t.__len__` | callable | `ida_typeinf.py` line 172 | a Python protocol method (``__x__``), which the language spells: the SDK's `udt_type_data_t` derives from `udtmembervec_t` (`typeinf.hpp:5600`), which is a `qvector<udm_t>` (`typeinf.hpp:5598`), the SDK exposes that instantiation as `udtmembervec_template_t` (`typeinf.i:378`), and its own list of the Python API has `udtmembervec_template_t.__len__` (`api_contents.brief:17340`); it stays on the list because the SDK states no signature for it |
| `ida_typeinf.udt_type_data_t.append` | callable | `ida_typeinf.py` line 181 | the model's own append, which is how the mock builds a `udt_type_data_t` (`ida_typeinf.py:329`) -- its class is plain Python and has no vector behind it, so it writes the method the vector would have given it (round 249: this sentence used to say the SDK has no `append` at all, which is not so); the SDK's `udt_type_data_t` derives from `udtmembervec_t` (`typeinf.hpp:5600`), which is a `qvector<udm_t>` (`typeinf.hpp:5598`), the SDK exposes that instantiation as `udtmembervec_template_t` (`typeinf.i:378`), and its own list of the Python API has `udtmembervec_template_t.append` (`api_contents.brief:17345`) |
| `ida_typeinf.value_repr_t.__init__` | callable | `ida_typeinf.py` line 115 | a Python protocol method (``__x__``), which the language spells: the SDK's own API contents lists `ida_typeinf.value_repr_t.__init__` (`api_contents.brief:17411`); it stays on the list because the SDK states no signature for it |
| `ida_typeinf.value_repr_t.__repr__` | callable | `ida_typeinf.py` line 129 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `idautils.Xref.__init__` | callable | `idautils.py` line 7 | a Python protocol method (``__x__``): the language spells the name, and the SDK states no signature for it |
| `KIND_CODE` | constant | `image.py` line 16 | the model's own item kind (image.py), not IDA's |
| `KIND_DATA` | constant | `image.py` line 17 | the model's own item kind (image.py), not IDA's |
| `KIND_STRUCT` | constant | `image.py` line 18 | the model's own item kind (image.py), not IDA's |
| `KIND_UNKNOWN` | constant | `image.py` line 15 | the model's own item kind (image.py), not IDA's |
| `MOCK_EXECUTE_RESULT` | constant | `ida_kernwin.py` line 658 | the model's own knob: what Form.Execute() answers |
| `WAIT_CALLS` | constant | `ida_auto.py` line 3 | the model's own counter: how often the analysis wait was asked |
| `ACTIONS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py`, `tests/test_ui.py` |
| `ASKED` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `ASKED_FILES` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `ASK_YN_ANSWER` | surface | ida_kernwin.py | a record the model keeps, written at `tests/harness.py`, `tests/test_apidocs.py` |
| `CHOOSER_ROWS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/harness.py`, `tests/test_apidocs.py` |
| `CHOSERS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py`, `tests/test_ida_probes.py` |
| `DISABLED` | surface | ida_kernwin.py.Form | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `DOCK_CALLS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py`, `tests/test_apidocs.py` |
| `EXECUTED` | surface | ida_kernwin.py.Form | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `FILE_ANSWER` | surface | ida_kernwin.py | a record the model keeps, written at `tests/test_apidocs.py`, `tests/test_port.py` |
| `FREED` | surface | ida_kernwin.py.Form | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `HEADLESS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/harness.py`, `tests/test_ui.py` |
| `IDB_PATH` | surface | ida_loader.py | a knob of the model's own: the path the tests move the session to (`tests/harness.py`) |
| `IMAGE` | surface | image.py | a member of the model's own database, not a name IDA has |
| `JUMPED` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `JUMP_CALLS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `KIND_CODE` | surface | image.py | a member of the model's own database, not a name IDA has |
| `KIND_DATA` | surface | image.py | a member of the model's own database, not a name IDA has |
| `KIND_UNKNOWN` | surface | image.py | a member of the model's own database, not a name IDA has |
| `LOADED` | surface | ida_idaapi.py | a record the model keeps, written at `tests/mock_ida/ida_idaapi.py` |
| `MENUS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/harness.py`, `tests/mock_ida/ida_kernwin.py` |
| `MENU_ATTACHMENTS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py`, `tests/test_ui.py` |
| `MESSAGES` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py`, `tests/test_apidocs.py` |
| `MOCK_EXECUTE_RESULT` | surface | ida_kernwin.py.Form | the double's own machinery, named ``MOCK_`` so it cannot be taken for IDA's |
| `MOCK_check_compiled` | surface | ida_kernwin.py.Form | the double's own machinery, named ``MOCK_`` so it cannot be taken for IDA's |
| `MOCK_check_form` | surface | ida_kernwin.py.Form | the double's own machinery, named ``MOCK_`` so it cannot be taken for IDA's |
| `MOCK_compile` | surface | ida_kernwin.py.Form | the double's own machinery, named ``MOCK_`` so it cannot be taken for IDA's |
| `MOCK_ids` | surface | ida_kernwin.py.Form | the double's own machinery, named ``MOCK_`` so it cannot be taken for IDA's |
| `NAME_CHARS` | surface | ida_name.py | a rule of the model's own: the characters it allows in a name |
| `POPUP_ATTACHMENTS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `REFRESHED` | surface | ida_kernwin.py.Choose | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `REFUSED_COMMENTS` | surface | ida_bytes.py | a record the model keeps, written at `tests/mock_ida/ida_bytes.py` |
| `REFUSED_JUMPS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/harness.py`, `tests/test_ida_9_5_api.py` |
| `REFUSED_MEMBERS` | surface | idc.py | a record the model keeps, written at `tests/harness.py`, `tests/test_ida_compat.py` |
| `STD_TREES` | surface | ida_dirtree.py | a record the model keeps, written at `tests/harness.py`, `tests/mock_ida/ida_dirtree.py` |
| `STRUCTS` | surface | structstore.py | a member of the model's own database, not a name IDA has |
| `TIMERS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/harness.py`, `tests/mock_ida/ida_kernwin.py` |
| `TOOLBARS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `TOOLBAR_ATTACHMENTS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `UPDATED_ICONS` | surface | ida_kernwin.py | a record the model keeps, written at `tests/mock_ida/ida_kernwin.py` |
| `WAIT_CALLS` | surface | ida_auto.py | a record the model keeps, written at `tests/mock_ida/ida_auto.py` |
| `_BADADDR` | surface | ida_bytes.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_BY_TID` | surface | structstore.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_CHOOSER_CALLBACKS` | surface | ida_kernwin.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_MOCK_Check` | surface | ida_kernwin.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_MOCK_Group` | surface | ida_kernwin.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_MOCK_Radio` | surface | ida_kernwin.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_MOCK_check_group` | surface | ida_kernwin.py.Form | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_MOCK_spans` | surface | ida_kernwin.py.Form | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_MOCK_title` | surface | ida_kernwin.py.Form | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_NEXT_TID` | surface | structstore.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_RAW_SIZES` | surface | ida_typeinf.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_StdDirtree` | surface | ida_dirtree.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_XREF_TYPE_MASK` | surface | idautils.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_all_inodes` | surface | ida_dirtree.py._StdDirtree | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_auto_name` | surface | ida_name.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_children` | surface | ida_dirtree.py.dirtree_t | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_fix_name` | surface | ida_name.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_free_variation` | surface | ida_name.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_is_tail_byte` | surface | ida_name.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_is_valid_name` | surface | ida_name.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_load_entry` | surface | ida_typeinf.py.tinfo_t | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_new_tid` | surface | structstore.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_norm` | surface | ida_dirtree.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_parse_decl` | surface | ida_typeinf.py.tinfo_t | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_ptr_bytes` | surface | ida_typeinf.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `_timer_t` | surface | ida_kernwin.py | the model's own, spelled with the leading underscore its copies of IDA's names do not use |
| `add_segment` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `add_xref` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `apply_struct` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `clear_items` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `delete_name` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `delete_struct` | surface | structstore.py | a member of the model's own database, not a name IDA has |
| `get_by_name` | surface | structstore.py | a member of the model's own database, not a name IDA has |
| `get_by_tid` | surface | structstore.py | a member of the model's own database, not a name IDA has |
| `get_item` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `get_segment` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `get_segment_by_name` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `get_xrefs_to` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `item_size` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `name_kind` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `new_struct` | surface | structstore.py | a member of the model's own database, not a name IDA has |
| `next_item` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `owner_of_name` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `read_uint` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `rename_struct` | surface | structstore.py | a member of the model's own database, not a name IDA has |
| `struct_size` | surface | structstore.py | a member of the model's own database, not a name IDA has |
| `structstore` | surface | structstore.py | a module of the model, not a module of IDA |
| `write_string` | surface | image.py.Image | a member of the model's own database, not a name IDA has |
| `write_uint` | surface | image.py.Image | a member of the model's own database, not a name IDA has |

<!-- unknowns:end -->
