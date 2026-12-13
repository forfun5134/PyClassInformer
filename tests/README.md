# Offline test harness

These tests run the plugin **without IDA**. They are not a replacement for a
real IDA run, but they exercise the parsing logic, the report writers and the
non-visual parts of the UI classes on a machine that has no IDA installed.

```bash
python3 tests/run_tests.py          # quiet
python3 tests/run_tests.py -v       # verbose
```

Requires nothing but Python 3.8+ (the standard library only).

## How it works

| File | Purpose |
| --- | --- |
| `mock_ida/` | A small model of the IDAPython 9.5 API: the chooser wrapper's callback table (`Choose.mock_features`, the two mandatory callbacks `OnGetSize`/`OnGetLine`, and the `OBSOLETE_*` bits it adds by itself when a callback is overridden), segments (both the documented `get_segment_info()`/`get_segment_info_by_num()`/`get_segment_ea_by_name()` and the `IDA_DEPRECATED` `getseg()`/`getnseg()`/`get_segm_by_name()` they replace, so either path can be exercised), bytes, names, xrefs, functions, comments, `ida_typeinf` structures and type comments, `ida_kernwin.Choose`/`Form` (its controls are readable, so a form class can be exercised without a UI)/actions, `ida_dirtree` (including the dynamic Functions/Names trees), ...; `Form.DISABLED` records the controls a form greyed out, which the model used to throw away |
| `fakepe.py` | Builds synthetic MSVC RTTI data (TD, CHD, BCA, BCD, COL, vftables) for x86 and x64, with correct MSVC layouts and RVAs, and returns the expected result |
| `harness.py` | Helpers: build an image, reset the global state between tests, run the parser quietly; the two files the plugin keeps on the machine (the options, the export folder) are pointed at a scratch folder, so a test never writes into the checkout |
| `test_symbols.py` | The vftables that only a symbol names (a PDB, no RTTI for them): both spellings of the symbol (`??_7Dog@@6B@`, `const Dog::vftable`, a nested class, a name only a demangler can read), the search (ranges, order, a name that is not a vftable), the parser (the notes, the option, the RTTI winning over a symbol, a symbol on data that is not a vftable, the base classes from the types), the object (no structures, no hierarchy, the vftable itself real, a pure slot, two classes not mixed, the one `has_rtti()` answer), the summary counter `from_symbols` (mixed and pure images), and every surface (empty CSV cells, `null` in the JSON, the dump, the tree without `COL at`/`TD at`, the comments, the three export formats and `run_pci` writing them) |
| `test_rtti.py` | Parser: databases of another platform/format (a MIPS database, an ELF file: one warning, nothing written), single/multiple inheritance, x86/x64, hierarchy paths, flags, pure virtual methods, broken RTTI (including the four ways a class hierarchy descriptor can be damaged, a base class array full of unmapped pointers, and a run where `get_32bit()` raises: the hierarchy says what it could not read, and one unreadable base class entry is counted without losing the class), long and undemanglable names, both structure backends, database switching, the base classes taken from a type (a PDB) when the binary cannot give them — and the helper that reads them out of a type, the APIs that are not there, a base class member whose flags raise while the members around it are still read, and the parser's own three fallbacks -- the member-type pass of `prepare()`, the offsets `parse()` asks a locator for, the typed addresses `reapply_structs()` asks the database for (round 184 entered the last handler no test entered: a locator whose read raises loses its class and says nothing, which is what row 9.91 asks of it) Round 191 added the mangling that ends with a single `@` and the base structure's refusal to describe its own members.  Round 220 reached the lines of §12 that needed no database: a row's `1 pure`, a signature that is not MSVC's, a failed end check with no record, a walk cut at `max_entries`, a `utils` built without its dicts.  Round 232 added the block scan (`TestTheBlocksTheScanReads`): a block of pointers is the slot reads of that block, a block of one slot, of three and of a thousand finds the same vftables, a block the database refuses is read slot by slot, and the scan asks the database for blocks rather than for slots -- the property the round measured. |
| `test_report.py` | JSON/CSV/text reports (including the cells a spreadsheet would treat as a formula and the columns appended to the CSV -- `BCA` and then `RVA`/`Owner`/`Mangled`/`Signature`/`CD Offset`/`Hier. From Types` -- each of which must name the same fact as the JSON and the dump): the exact schema (keys of the document, of a vftable and of a hierarchy entry), column order and the index stability of the list's columns, a cell-by-cell agreement check between the CSV and the JSON, chooser row parity, file writing, error handling, and the layout rules of the text dump (constant fields are printed only when they deviate), and the export dialog starting in the folder of the last export, which that export records (round 125); round 191 added the three answers only one kind of database gives -- the processor's own name for a database that is not x86/x64, `rtti_pci.<fmt>` for a database with no input file, and a row built without the utils of a run (the reason round 166 could remove `_addr(ea, u)`); round 190 gave the export-with-nothing test the `setUp` it lacked -- it read the session's `LAST_RESULT` without emptying it, and a shuffled run found a report another test had left (seed 1) |
| `test_ida_9_5_api.py` | The plugin against the official IDA 9.5 SDK: the `__ptr32` + `FRB_OFFSET`/`REF_OFF64\|REFINFO_RVAOFF` representation of an RTTI pointer (the one the SDK's own `modify_struct_member.py` example uses), a full pointer and an integer having none, the documented `idc.add_struc`/`add_struc_member` arguments and both of `add_struc`'s failure conventions, `get_member_by_name()` not depending on `find_udm()` filling the member in (with and without), and the byte-wise string scan without `ida_bytes.BADADDR` |
| `test_search_area.py` | The area the parser searches: `.rdata` + `.data` by default, every `DATA` segment (header segments excluded) when the sections were renamed or one is missing, the first `CODE` segment when `.text` is renamed, the segment lookups answered both ways (the documented 9.5 calls and the deprecated pointer calls, compared field by field), `update_valid_ranges()`, the merged ranges the summary and the JSON print (one line for touching ranges, two for separate ones), a renamed binary that is still parsed, and the width of an untyped vftable slot (8/4/2/1 bytes by segment bitness) |
| `test_ida_compat.py` | The compatibility layer, by removing the newer API from the mock (round 183 added the property behind the four-version comparison: only the clock and the version may differ between two reports of one result, which is what the comparison's `generated` field had been quietly demanding) and watching the older one answer (and, since round 161, by making its calls raise: the menu that will not be deleted or re-attached, the `udm_t` that refuses an attribute of `copy_udm()`; and the same binary parsed at SDK 950, 900, 840 and 760, whose dump, summary, warnings and base classes must be identical while the structures come from `tinfo_t` above 9.0 and from `idc` below it): the version (SDK number, the kernel string, neither), `has_module()`, `terr_ok()` for a bool/an int/anything else, `XREF_EXACT` present or not, saving a type through an API that takes two or three arguments or raises, finding a type by name or by tid, `get_struct_tid()`'s three chances in order (and all three raising), `_udm_index()`, the lookups that raise (`_type_exists()`, both reads of `_existing_struct_matches()`, the key of `ensure_registered()`), the legacy backend refusing a string member or its own size, and the type system's own second chances (a two-argument `set_named_type()` of IDA 7.x, a value representation or a member type it will not take, a named-type lookup that answers through a type id), and `create_struct()` (each backend first, the reuse of a compatible type, a foreign same-named type kept and said once, a backend that reports another size or raises, no backend at all still giving the offsets, `apply_struct()` idempotence and the `apply_tinfo()` fallback); and, since round 215, the answers IDA gives when it has *nothing* -- an `ida_struct` that is there and one that is not (the flag that picks the backend), a base class that is not a UDT and one whose details cannot be read, `create_ptr()`/`create_array()`/`create_udt()`/`add_udm()` refusing, `set_udm_type()` in both of its forms (and the four-argument one raising before the two-argument one refuses), `set_named_type()` answering a `terr_t` that is not ok, a named type that exists and is not a structure, an existing type of the right size with no readable member list, a `create_struct()` and a `get_type_by_tid()` both refused, and the two branches that cannot be taken (the `else` of a member kind `compute_layout()` has already refused, and the `if registered:` a second False returns before) with the test that says why -- 616 statements at **99%**, one line and two branch sides left) |
| `test_qtutils.py` | The Qt helpers without a real Qt: the binding chosen by the IDA version (PySide6 from 9.2, PyQt5 before, each as the fallback of the other, none at all), `get_qver()` from the reported string, the `SDK_VERSION` of a broken IDA, every helper's neutral value when no binding exists, the parent-chain walk (which widget is wanted, the title, the main window as the end, the `max_try` bound, a `TWidget *` Swig object wrapped or used as it is, one pixel grabbed), the toolbar re-show (hidden → shown, visible → moved to the top area, the Qt 6 enum, a toolbar that refuses to move), and the hook (installed, removed, a failing `open_navband_window`, a failing `unhook`); round 190 gave the failing-unhook test the assertion it lacked -- the destructor has to try the unhook, and a hook it could not remove is still installed |
| `test_ui.py` | Result chooser (rows, colors, navigation, export actions), Method Classifier (renaming of `sub_`/`nullsub_` names, a name the user set, FUNC_LIB, tree items, the order of the paths), the class folders on a dirtree that refuses a folder without a parent, moves that a tree refuses or accepts while reporting a failure, folder names (a separator, an empty name, a name too long for a folder), `run_pci` end-to-end (including the color fallback, and one step failing at a time: the warning names the step, the rest of the run still happens), and the menu entry (the chosen options are used, Cancel runs nothing, a dialog that cannot open prints a warning instead of raising), and the options entry writing the answers of the dialog to a file of its own (round 124), and a report-only run end to end (the sentence, an unchanged name and comment, and the control where the same run changes both); round 190 gave the destructor test the assertion it lacked -- the entry owner has to be asked, and the menu entry is still registered when the teardown stops on its first question Round 191 added the three `update()`/`activate()` handlers IDA calls, the chooser's `CH_MULTI` list form and its `OnClose()`, the tree's inode index (`update_parent_dir`/`rename_inode`), `item_name()`'s fallback and `get_ref_funcs()`'s xref branch, and round 233/234 added `TestTheClassACtorBelongsTo` -- the class a `possible_ctor_or_dtor` name is given (the locator's, the most derived of the vftables a function writes, and none when two unrelated classes fit), the folder it is put in, the function comment that lists every class it is a candidate of, and the name a class can take only once: the other candidates are counted and said once; round 236 added `TestTwoInstancesOfOneTemplate` -- `Box<int>` and `Box<char>` are two classes and one short name, so the whole name is written for both and the second instance is no longer refused in silence -- and `TestANameTheDatabaseRefused` -- the names `set_name()` answers 0 to are counted, said up to five, and the r234 candidates that are refused by a name this run wrote are not counted twice; round 237 added four: an instance that derives from an instance keeps its base, its constructor is named after the instance, a class is not its own base, and the path entry that is skipped is the whole name -- the short name dropped `Box<char> : Box<int>` and left the constructor unnamed; round 240 added one more and changed what two of those read: a base is stored by its whole name, so a function that writes the vftables of `D : Box<int>` and of `Box<char>` is two unrelated chains and keeps its name (before it, the short name `Box` made it look like one class and it was named after `D`)  Round 219 reached the last of §12's lines that a test could reach: the `counters = {}` of every function whose docstring says the dict is optional (three in this file). |
| `test_utils.py` | `ida_compat` (versions, layouts, structure creation — including a same-named type with another layout, which must be kept and reported once per database — structure reuse), `pci_utils` (vftable detection — including the cases that must *not* be a vftable: a misaligned RTTI pointer, a pointer into code, a slot that points at data — method walking, ARM Thumb normalization), `qtutils` without Qt, the library class rules (the shipped file, the three kinds of rule, a broken pattern, a missing/malformed file, a non-string value, the template-argument fallback, parsed once), the `dirtree_utils` helpers (recursive walk, `search_path`, an entry that cannot be resolved, an unknown inode, `ensure_dir()`: every level, normalized path, the root, a folder asked for once, a failing `mkdir`), `get_strlit()` and `get_vtbl_methods()` report a string or a vftable that is longer than the limit, the options (the form defaults are the `pci_config` defaults, every option reaches the form and the README table, Cancel returns nothing, OK returns the options of the user, the form is disposed on every path — also when reading a control fails — and the form keeps no dead state), plugin entry point, and the options (the form, the documentation, and the file that remembers the last answers: a round trip, a missing file, a damaged one, another `format`, no `options`, an unknown key, a value of the wrong type, a folder that cannot be written), the export folder it remembers in a file of its own (round 125: a missing record, a round trip, a damaged one, another `format`, no folder, a folder that is gone, a record that cannot be written), and the rule that neither file is ever written next to the module by a test, and "report only" (one option for the five that write: the constructor's rule, the `WRITES` tuple, the five greyed out and given back, the saved read-only answer) Round 191 added `SaidOnce`'s length and the exact string `StructInfo.__repr__` writes.  Round 220 reached the lines of §12 that needed no database: a row's `1 pure`, a signature that is not MSVC's, a failed end check with no record, a walk cut at `max_entries`, a `utils` built without its dicts.  Round 232 added the index the xref fallback of `get_cols_by_col()` looks its locators up in: the dictionary is walked once for all of them, not once per locator, and the answers are the same ones. |
| `test_colors.py` | The user/library colors taken from the Functions chooser: round 209 added the argument the calls are made with -- the caption `"Functions"` and not the object `get_chooser_obj()` answers (the SDK takes a caption on both entry points), and the walk that the object form is nowhere in the package; the address may sit in any column, a name that is not an address, a function that is absent, a row without attributes, the colors of the chooser, the built-in defaults (`default_colors()`, dark theme, a failing theme check), the dark theme color, a database without library functions, and two reads in a row; round 190 added the two colours that are written twice -- and round 228 made the copy impossible: the five default arguments of `mc_tree`, `pci_chooser` and `method_classifier` name `get_func_colors.DEFAULT_LIB_COLOR`/`DEFAULT_GEN_COLOR` now, so the colours are one constant each (`get_func_colors.py:11-12`), the light and dark theme coming from `default_colors()` |
| `test_annotation.py` | Comments and type comments (including a rejected class hierarchy descriptor, which must not claim a count, a base class array or a hierarchy it does not have, and names the base classes the types know): exact text of every comment kind (mangled name of the type descriptor, BCA address, `contained`/attribute of a base class descriptor, a deviating locator field, the `[pure]` slot marker, a data reference versus a constructor), idempotence, "a user comment is never overwritten", "a reference never replaces the description of a structure", the per-kind switches, and `run_pci` with the option on/off  Round 219 reached the last of §12's lines that a test could reach: the `counters = {}` of every function whose docstring says the dict is optional (three in this file). |
| `test_inheritance.py` | The hierarchy machinery without a database: the offset of a base class path (one vftable, several vftables, an entry that is not a vftable offset), whether a path belongs to a vftable (a virtual base, the vftable that owns the slot, a path that two vftables need), and that the virtual inheritance state is per class hierarchy descriptor (two vftables of a class share it, another class cannot interfere, two classes with the same name stay apart) |
| `test_facts.py` | The wording shared by the dump and the comments: every field helper (`plural`, `pmd_text`, `contained_text`, `attributes_text`, `signature_text`, `cd_offset_text`, `self_text`, `mangled_note`) in its normal and its deviating form, that the two surfaces print the same fact for the same structure, and that neither module keeps a private copy of a shared wording  Round 192 gave `TestPlural`'s identity test the reload it needs: the surface is reloaded the way IDA's own load does before `pci_annotate._plural` is compared with `msvc_rtti.plural`, because a `require()` reload elsewhere in the suite makes a new function object and `reset_modules()` imports rather than reloads (seed 9 failed on it). |
| `test_port.py` | The port tool, in its three parts. The *port file*: every vftable of the database (class, offset, slot count, library state, hierarchy, the name and method part of every slot), a short method list marked `complete: false` with the slot it stopped at, the header (input file, architecture, image base) taken from the same helpers as the report, the file read back unchanged, and the refusal of anything that is not a port file (a report of this plugin, garbage, a newer `format_version`, a record whose `slots` do not match its `methods`). The *match*: the same class and slot count, a sub-class matched through its base class (and the nearest base winning when a parent has the same count), the offset deciding between the vftables of one class, the four reasons a vftable is left alone (another count -- both numbers named --, not in the file, a short list on either side, an ambiguous class), and the class that has another hierarchy, which is flagged. The *writing*: the names written, an analyst's name kept (and `force`), a second run that writes nothing, a slot that is not a function (`add_funcs` for the other answer), a pure slot left alone, `FUNC_LIB` from the library state of the port file, a refused name counted and said once, the hierarchy comment written only where the database has no hierarchy of its own (as a *repeatable* comment, so the plugin's own comment stays), never over a comment of the analyst's, the comments of the analyst's (what travels, what never does, and the four answers of the receiving database), a dry run that writes nothing, and the three menu entries (registered, labeled, the preview and the confirmation writing nothing when they are refused, and a plugin load/unload). The *names a PDB gave*, which are carried like any other name: the mangled and the demangled spelling of a slot (`?speak@Dog@@UEAAXXZ`, `Dog::speak`) as they are in the file and on the other side, a name without a class kept for the same class, the class component of a mangling rewritten for a sub-class (nested classes both ways, another class in the name never rewritten), the names that cannot be composed and are refused (a lambda invoker, an operator, a template, a demangled constructor or destructor, the two counters of a refusal -- the file has no name, the file has one this tool may not write -- kept apart), and the database that *only* a PDB describes: no RTTI at all, the class from the vftable symbol (mangled or demangled), its methods in the port file, a short list still short, a name the receiving database's own PDB gave kept as it is, a second run over a rewritten name writing nothing, the characters of a name (the gate `ida_name.is_ident()` puts in front of every write: a demangled prototype, an operator or a name with a space is refused with a warning and its address, and a mangled name goes through), the library flag written through `ida_funcs.set_func_flags()` (counted as refused when IDA says no), the warning of a refused name surviving another refusal that shares its counter, and the counter line: every word of it with 1 and with 2, so that a label that is a noun takes the number with it (`1 pure slot`, `2 pure slots`), a label that is a verb does not (`1 renamed`), and a count of zero prints nothing; and a **template** class, which the port tool refused as a class until round 238 (`Vector<int>` was no identifier): `can_be_a_class()` reads a name as scopes and template arguments, `can_be_mangled_class()` still refuses one for a *mangled* rewrite, and a class the database cannot keep is composed, refused by `is_ident()` and counted with the name in the warning -- two tests drive a slot matched through a base class of `Box<int>` to the name the classifier writes; and a constructor of a *nested* template, whose class is read at the last `::` outside `<>` (round 239): `Box<std::pair<int,int>>::Box<std::pair<int,int>>(void)` is a constructor of the whole class, the port file's `method` field is not `pair<int,int>>`, and a name whose only `::` is inside its brackets is a class name with no method in it  Round 219 reached the last of §12's lines that a test could reach: the `counters = {}` of every function whose docstring says the dict is optional (three in this file). |
| `test_silent_handlers.py` | The handlers that say nothing: a syntax-tree walk finds every `except` whose body only passes, returns, breaks or continues -- 97 of them in 72 functions, in the package and in `pyclassinformer_plugin.py` -- and each one must be on a list in the test with a category that says why silence is right there (`probe`, `fallback`, `cosmetic`, `cleanup`). A new silent handler fails the test until it is given a message or listed, a listed handler that starts reporting fails it too, and the totals the README states are checked against the scan; round 190 turned it on the last Python in the repository that no walk read -- `tests/*.py` and `tests/mock_ida/*.py`, four silent handlers (two in the model, a reader that skips a file that does not parse, and a `tearDown`) -- and added the rule that every `.py` file of the repository is read by one of the three walks, so a fifth folder cannot be forgotten; a silent `except` in a test is the worst place for one, because a test that stops testing goes on passing. Round 189 turned the same walk on the tools themselves -- `tools/*.py` and `tests/harness.py` have six silent handlers (an SDK file that does not parse, a pywrap that does not parse, an integer expression the evaluator cannot read, a model file that does not parse, a package file `tokenize` refuses, and "there was no state file to remove"), a second table with the same rules |
| `test_broad_handlers.py` | The handlers that catch everything around a call of this package's own (round 210): a syntax-tree walk finds every `except Exception` whose `try` body calls a function defined in the same module or a method of `self` -- 26 handlers, 29 calls, in 10 modules -- and each one must be in a table here with the *door* it guards.  Four kinds, each checked rather than asserted: `body` (11 calls, the IDA call is in the `try` body -- the package function the handler also calls is what runs when IDA answers `False`), `function` (14, the IDA call is one level down: `get_chooser_data()` is `get_chooser_rows()`, `write_document()` is `open()`), `callback` (3, a `__del__` or a `__call__`, which must not raise), and `repair` (1, which re-raises).  The anchor is a literal name looked for in the place the row names, so a row cannot outlive the call it claims; a new broad handler around the package's own code fails the walk until it has a row, and §8 of `docs/inventory.md` must state the three totals the walk finds |
| `test_the_calls.py` | The three ways a call dies before it runs (rounds 211--213): a call of a function this package defines with an argument that does not fit its signature, a format string with a placeholder its call cannot fill, and a name IDA does not have.  The argument walk resolves a bare name, `self.method()`, `Klass.method()` and an imported name across **every `.py` file of the repository** -- 3781 calls, none wrong -- and knows which of them takes an implicit `self` (`@staticmethod` none, `@classmethod` `cls`, a plain method called on its class the instance the caller passes); the placeholder walk counts `{}`/`{2}`/`{name}` of a `.format()` and the `%s` of a `%` -- 877 templates, 791 countable and all filled, 86 the walk cannot count (a starred tuple, a tuple in a name), which the test names one by one; the name walk reads every `ida_x.name`, every `from ida_x import name` and every `getattr(ida_x, "name", ...)` probe, and every call of one, against the model under `tests/mock_ida/` (itself held to the 9.5 SDK by `tools/sdk_check.py`) -- 277 names over 17 modules, 633 calls of which 557 are fitted against a model signature, 26 probes, 6 calls skipped because they sit inside an `assertRaises` and are wrong by design, none missing, with `ida_idaapi.IDA_SDK_VERSION` on an `ELSEWHERE` list of one because the model keeps it in `ida_pro` (`tests/mock_ida/ida_pro.py:3-4`).  All three walks are fed a source that is wrong in every way they know, so a checker that stopped checking fails; a call on an object of a type the walk does not track and a `*args`/`**kwargs` site are skipped and said so.  The walk does not read its own file: a gate that counts itself moves its numbers with every edit of its own text.  Round 213 is why that matters twice over: the name walk had been counting its calls without fitting one of them, and the file set was a list of folders |
| `test_the_sentences.py` | The sentences the plugin says that no other test quoted (round 119): each one is reached on purpose and quoted in full, so a renamed variable, a dropped clause or a `{}` left in a message fails a test instead of going out in silence |
| `test_sentences_tool.py` | The walk of `tools/sentences.py` as a script: what counts as a sentence's text, the split at the values it fills in, a value-free prefix that is letters only and at least twelve characters, a sentence a test quotes whole and one that is only explained, the refusal of an unexplained sentence, and the counts line the documentation quotes, and the rule of round 181 that a docstring is prose about the code rather than a test of it -- a sentence whose only match is a docstring is not read; and round 188 added the `--root` guard: a folder that is not the repository -- the wrong root, or a checkout where the document was not written -- is named with the file it wanted and exits 2, instead of the `FileNotFoundError` traceback of the first `open()`, which said nothing about the folder the person typed; round 189 added the two modes of the command -- the default report a person runs (which no test had produced) and `--verbose` -- and the gate's exit 1 |
| `test_sdk_check.py` | The readers of `tools/sdk_check.py` that are easy to get wrong, on a two-file stand-in for the SDK: the integer expression evaluator and the header scanner, and the two verdicts that carry a judgement -- a form's own account of its fields and its ids, and the six control steps the mock and the SDK must answer the same way, where a step that raises is a difference and not a crash (round 155); and the `constants` rule of round 164 -- the model's uppercase names split into numbers and non-numbers, and a name the SDK numbers that the model gives a tuple to is a disagreement, not a name nobody compared (round 185 added the other direction of the constants audit: a name no header gives a number to is either on `UNRESOLVED` with a reason, or the check fails -- a misspelled IDA constant used to pass; and round 186 did the same for `surface` -- its walk now descends into a class inside a class (three names were never compared), and each of the 90 names the model has and the SDK does not is classified by a rule whose evidence is printed, or the check fails)  Round 192 made `LOCAL_FILES` a walk of the four folders that hold this repository's Python instead of twenty-two hand-written names, and added the three tests that hold it: the folders are read, the model under `tests/mock_ida/` is not (its modules are called `idc.py`, `ida_kernwin.py`), and the real tree answers its own files. Round 203 added `answers`: the documented answer of every call the plugin drops, on a stand-in header with `\return success`, `\return void` and a count -- a discard with no reason fails, and an entry whose call reads its answer again fails too, so the list cannot outlive its reason; round 204 turned the same rule on the package's own calls -- a function that returns a value at all (`return None` does not count) -- with a second list, `UNREAD_LOCAL`, and the walk reads an `import pyclassinformer.x as alias` inside a block as well as at the left margin, because `method_classifier` imports two modules under `if tree_categorize:`; round 205 added the third shape of call -- `self.method()` resolved against the class it sits in, so `self.Refresh()` and `self.hook()` are none of the walk's business -- with a third list, `UNREAD_METHOD`; round 206 turned it around and asked what IDA calls *into* -- the twelve classes that derive from an IDA one -- against the members the export list spells out for that class (`ida_kernwin.Choose.OnGetLine`) and, for the classes the list leaves empty, against the C++ class its header declares, function pointers included, which is how `pci_plugin_t.init()` became an override; with a third table, `OWN`, for the own names nothing in the package calls, and two rules that fail outright: a name that differs from the base's only by case, and a pure virtual left unimplemented; round 207 added the *shape* of every callback -- three sources in order (the Python stub, the C++ declaration, the SDK's own examples), the two directions that make IDA raise a `TypeError` (a callback requiring more than it is handed, one taking fewer than the declaration has), the harmless one, a callback no source describes, and the `pywraps/` classes the harvester now reads; and, since round 216, the C++ declaration as a signature of its own -- a `pywraps/py_*.hpp` wrapper a `swig/*.i` renames, and the module header's own declaration -- with `model_fits_declaration()` pinned in its four answers (the direction it is for: every call the model accepts must be one the declaration accepts), the two model functions it found (`apply_tinfo()`'s and `parse_decls()`'s optional arguments, which the prototypes do not have), a matching model, one taking more than the prototype, a name neither route knows, and a typed cast of a number read as the number it is -- `ea_t(-1)` and `(ea_t)(-1)` and a nested `ea_t(uval_t(-1))`, with `BADADDR`/`BADIDX` the two names the constants check no longer calls unreadable (round 218), a class method read out of the body of the class its key names (round 217), a method the model does not fit, the four kinds a name the SDK documents nowhere can be -- the export list has it, one of three rules of the model owns it, a protocol method, a name documented elsewhere -- and a public name that is none of them, which fails the check (round 223), and the two ways `header_class_at()` used to read the wrong bytes: a forward declaration followed by a comment taken for the class, and a body cut at a nested class's `};` instead of at the brace that balances; round 230 the Python layer's own deprecation table (`pywraps/py_*.py`: a renamed function, a renamed class, an overload, a member name that keeps its class, and the module a `py_*` file belongs to), and round 231 the table of everything unknown (`unknowns`): a row per name with a kind and a reason, a document with no markers refused, and the two ways the document and the walk can disagree -- a row the walk does not have and a row the document lost. |
| `test_both_widths.py` | The same database at both pointer widths (round 177): 241 fixtures were built at 64 bits and 11 at 32, and the eleven were all in the parser and `ida_compat` -- the report, the port file and the text had never seen an x86 database. The classes, the methods, the hierarchy paths, the summary and every writer's rows must be the same at either width, while the locator's signature (1/0), its `pSelf` field and every address must differ |
| `test_census.py` | The four buckets checked against the tree (round 228): `tools/census.py` gives every integer literal of the package a role read off its syntax, and a role that *decides* something must be cited by §5 or §9.4 while the structural ones say in words what the number is (an index, a bit shift, a column width, a named flag, a `getattr()` fallback, the radix of a text field). The file holds the seventeen roles from one line of real syntax each, the walk over this repository (**132 literals in 33 values**, 0 complaints), and the rule's teeth: an uncited comparison complains, the same literal cited is silent, a citation past the end of the file complains, and a note written for a literal that is gone complains |
| `test_the_gates.py` | The four offline gates run as **commands** (round 178), plus the two numbers of the documentation's verbatim block that need no SDK -- the surface count and the module-level function count, recomputed from `tests/mock_ida/` after round 181 found them five rounds stale: each must exit 0 on this checkout with a summary that agrees with an independent count, exit 1 on a copy with one deliberate break (a citation of a row that is not there, a function nothing calls, a sentence no test reads, a row deleted from the middle of the checklist), and exit 2 on an unknown command. Round 178 found that no test had ever called any gate's `main()` -- the argument parser, the summary line and the exit status, the part that says green or red, were the tools' 407 unrun statements -- and that `sentences.main()` and `sdk_check.main()` were the only two of five that could not be given arguments ; round 214 runs them as **programs** too, which no coverage run could see: `--help` for the four that parse options, a wrong `--root` refused with exit 2 and the name of the missing folder, `rows_check.py` exiting 1 with the one complaint it has, and `tools/ida_probe.py` executed as a script against the model (seven rows, none from its own handler) -- the tools are 83% covered; five of the eight lines the four gates left unrun were the `if __name__ == "__main__"` line itself (round 230: the rest is `tools/sdk_check.py`, whose readers need an SDK checkout).  Round 214 also feeds the two branches the repository gives no input for: a silent handler that ends in a bare `return`, and an f-string read by `tools/sentences.py`.  Round 257 asked the refusals themselves: thirteen tests, eleven of them one broken case each for the sentences `tools/bounds_check.py` has for its own table (an expectation that is not a word, a §5 row the document no longer holds, a file that is not there, a line that is not there, a literal moved to itself, a renamed test module, a `survives` case whose row does not promise it, a row of five that no case moves, an edge neither killed nor provably the same, an edge that changes nothing and gives no reason) and the `--root` that is not the repository, and the other two run the commands no test had ever run, `census.py walk` and `inventory_check.py lists` |
| `test_outside_ascii.py` | Names that are not ASCII (round 179): a fixture's type descriptor is sized in bytes and not characters, so `日本語クラス` comes through whole -- as a class name, a mangled name, a method name, a base class and in every writer; `MAXNAMELEN` is a `char` array, so 511 bytes fit and `name_too_long()` says so (300 Chinese characters are 900 bytes); and a name this database cannot keep is still carried by the report and refused by the write, with the characters and the length told apart |
| `test_port_file_checks.py` | Every way a port file can be refused (round 180): `document_problem()` has seventeen refusals and five of them had never been reached -- the format version, the list of vftables, an entry without a class, an entry without slots, and a slot count that is not the number of slots. Asking turned up the defect: the two *version* checks had no `isinstance(..., bool)` guard, so `"format_version": true` was accepted as version 1 in both the port file and the report. `is_a_version()` is now the one place that rule is written, and a gate counts the refusals in the source and requires a case for each |
| `test_ida_probes.py` | `tools/ida_probe.py` run against the model (round 175): every probe must answer (round 175 found two that lacked the API they call -- `get_chooser_obj()` and `idautils.Functions()`, both documented in the SDK and missing from `mock_ida/`), every section must print the `[row 9.x]` it answers, and the rows must be the ones §6 of `docs/inventory.md` names (six until round 189, seven since); round 189 added the branches no run had entered -- the wrapper that keeps a failing probe from hiding the five behind it (and the next probe still runs), row 9.37 with a Functions window open, row 9.39's two `apply_tinfo()` calls once the structures are registered, and row 9.90's list of mangled names -- and the first of them found a real defect: the probe asked `get_chooser_rows(chooser, GCRF_ALL)`, two arguments, where the documented form is `(cri, chooser, what)`; and round 189 added row 9.92's probe, which asks both forms of `get_chooser_rows()` -- the caption and the object `get_chooser_obj()` answered -- with the window open and with it closed, because the header names a caption and the plugin passes an object; and round 190 added the question the decorators and the tuple ask of each other -- every `@probe` function is one `PROBES` runs, and none of them twice, the runtime half of the fifth rule of `rows_check.py` -- and row 9.92's form that raises instead of answering |
| `test_workflows.py` | The workflows of `.github/workflows/`, which nothing read before round 187: every file has a name, a trigger and a `jobs:`; every `run:` command is `python3 <a script that is in the repository>` (the option before the script is skipped, `-W error::ResourceWarning`); no command installs or downloads anything, so the job is reproducible; the offline gates the workflow runs are the documented list of them, in order, including the suite once with an unclosed file as an error; the SDK comparison is not claimed as run there, because the job has no SDK checkout; the spelling job's ignore list is the three words, each with the comment that says why, and the two files use one version of each action (round 187: the spelling job's `checkout@v3` was a runner GitHub has retired) and, since round 188, the order of the suite: `--shuffle` is a step after the two fixed-order runs, and six tests hold the runner (the same seed the same order, another seed another order, no test lost, a `--seed` that is not a number is exit 2, and, since round 247, a failed shuffled run naming its seed at the end of the output -- where a CI log is read -- and not only before the dots) and the step itself |
| `test_the_two_ways_in.py` | The two ways IDA runs this code, run here (round 224): the script file executed with `__name__ == "__main__"` -- which is what `idat -S"pyclassinformer/pyclassinformer.py"` does -- doing a whole analysis and writing its comments, and the same file imported *not* running; then the plugin, which the kernel starts three other ways: `pci_plugin_t.run(arg)` forwarding to its `plugin_mod` (the 7.4 shape), `pci_plugmod_t.run(arg)` calling `run_pci(icon=...)` with the module's own icon (the `PLUGIN_MULTI` shape), and the `script_dir` fallback taken from the layout IDA installs the package in (`plugins/` holds the file, the package is one level up) by answering `False` from `os.path.isdir` for the first candidate and reloading the module.  These four were the four statements §12 of `docs/inventory.md` called a `guard`, and the table is empty now: every statement of the package and of the plugin file runs in some run of the suite. |
| `test_the_names_read_by_string.py` | The names the package asks for by string, which no walk of attribute access can see (round 248): every `getattr()`/`hasattr()` of an imported `ida_*` module whose name is a literal must be a name `tests/mock_ida` defines -- 29 of 29 are -- and every name built at run time must be one of the four shapes that are this plugin's own (its five `"_pyclassinformer_..."` keys on `ida_kernwin`, `"CHCOL_"` plus a column name, the `("", "OBSOLETE_")` spelling pair, and the `DTE_*` family read out of `dir()`). The obsolete spellings are half the answer: 9.5 marks the four dirtree bits `OBSOLETE_*` (kernwin.hpp:3258-3274) and the Python layer re-exports them under the historical names (pywraps/py_kernwin_choose.py:443-454), so `chcol("INODENAME")` answers 0x400000 and the test runs both halves |
| `test_the_tests.py` | The suite looking at itself (round 176): no two tests may have the same body (the comparison is of normalised syntax trees, so a copy cannot hide behind a rename -- round 176 found one pair, and it was the campaign's own), no assertion may compare a constant with itself, no `test_` method may be defined twice in a class (the first one disappears), and nothing may be skipped; and, since round 188, every module-level record the model and the package keep -- every list, dict or set something writes to -- is either reset by `tests/harness.py` or in its `KEPT` table with a sentence, which no module of the package may read, because a record nobody resets is a test that passes by the order it ran in (it found nine) |
| `test_rows_check.py` | The two files of open questions held together (`tools/rows_check.py`, round 168): the row ids of `docs/real-ida-checks.md` are contiguous and appear once, every `row N.M` the docs, the tests and the tools name exists, every row of §6 of `docs/inventory.md` names a row or says `nothing` -- the rule that caught the two loose ends of rounds 163 and 166 -- and the README's count of the checklist is the checklist's count, and every doubt whose row §6 names has a probe in `tools/ida_probe.py` (which this file also compiles: it only ever runs inside IDA); round 188 added the `--root` guard: the file it wanted, and exit 2, instead of a `FileNotFoundError` traceback; round 189 added the three answers for a tree that does not have the files (no §6, no probe script) and the "§6 names no row that settles it" rule, which no test had entered; round 190 added the fifth invariant -- every `@probe` function of the script is in its `PROBES` tuple, every name there is a decorated function, none twice, and a script with no tuple says that nothing runs -- because a probe that is written, counted as a row's evidence and never executed was invisible to every gate; round 235 added the sixth invariant -- the code §6 cites is pinned: `method_classifier.py:404` names the line that reads the class and `PINS` says what that line holds, so a citation whose line has moved under it is a complaint, and the fixtures build their module-and-line rather than writing one, because a literal one in this file is a citation the SDK check reads |
| `test_inventory_check.py` | The inventory walk of `tools/inventory_check.py`, on a throwaway checkout: a `pass` body, a body that is a docstring and a `pass`, a constant return, a parameter nobody reads (`self`/`cls` aside), a parameter that is only stored, a `#` comment that admits something and a docstring that merely says the word (a docstring is documentation), the eight words an admission is made with, an integer default that is a bound and the three that are not (`-1`/`0`/`1`, a colour, a non-number), a word compared twice and one compared once, an answer whose finding is gone, a reason shorter than a sentence or without its full stop, a removal the document does not name, the block of §9 that `counts --update` writes (round 166), and the `executed` command of round 191 -- a definition whose body no measured line reaches, one that one measured line saves, a file the coverage does not measure, the sentence and exit 1, and the two ways it can be pointed at nothing (no `--coverage`, a file that is not there); item 102's table of the walks and its sample output, held against the tool (round 172, which found it still listing five walks); round 182's reading of the prose of §8 (a round named by two paragraphs was a paragraph written twice, which round 181 had done) and of the table above it (a round with two columns, one of them the figure from the middle of the round); the call graph of round 167 -- a definition nobody calls, one called by name, one called as an attribute, and a callback IDA calls by name, which looks exactly like dead code; and, since round 188, the `--root` guard of both commands (the file it wanted, exit 2, no traceback); round 189 added `main ["counts", "--update"]` (the command the workflow runs), `without_block()` on a document without the markers, a parameter defaulted to `None` or `True` (not a bound), and a package file `tokenize` refuses; round 220 gave each of those statements a word from `MISSED_SHAPES` and made the command refuse both a line with no word and a word with no line; round 219 added the command itself, `missed`, which lists every statement no run executes with the function it is in (§12 of the inventory) -- its table written and compared, a pipe in a statement escaped, a covered statement leaving the table, and the two answers `--coverage` owes. |
| `test_hygiene.py` | The source itself (round 183 added the plugin manifest: descriptor version 1, its name is the plugin's `wanted_name`, its entry point is a top-level file that defines `PLUGIN_ENTRY`, and its version is the constant the reports carry; round 182 added the spelling job's ignore list as a contract: exactly the three words, and every one of them still in the tree; round 181 added the rule that every `open()` is closed, after seventy-two `ResourceWarning: unclosed file` lines turned out to be nobody's business; round 209 added the rule that every number an *operator* scales by is cited by §5 of `docs/inventory.md` -- the bit-to-byte `8`, the `100`/`10` of a version, the mask `& 3`, the width of a rule, and the tree's nine column widths -- with the self-test that the walk still sees one; round 208 added the rule against the `ModuleNotFoundError = ImportError` shim -- a Python-2 guess four modules carried, deleted, and a red check if it comes back): no import nobody reads (a walk with nested scopes, and a self-test that it still sees an unused one), no module-level name that nothing in the package reads (the walk that found `ida_compat.IS_IDA_95_OR_LATER` in round 163, with a self-test), every file parses with `ast.parse(..., feature_version=(3, 8))` -- and no post-3.8 standard-library name of the three tables is reached (round 173: the modules that arrived later, the calls on *their* module, and the names that cannot be anything else here, which is why `os.walk` is not flagged) -- the Python the README promises --, no builtin is subscripted as a generic, and no standard-library name added after 3.8 is used; round 218 read §5's *fifth* column -- the test each row offers as its proof -- four ways (the file exists, the function and the class are defined in it, the line citation is inside the file, and the line holds code rather than a blank or a comment), with three doctored rows self-tested (`TestTheTestsSectionFiveNames`); round 245 added the handle watch of the suite itself -- `run_tests.py` records the `ResourceWarning`s of a whole run and fails on them, because `-W error::ResourceWarning` cannot fail a warning raised in a `__del__` (it is printed by `sys.unraisablehook` and the process exits 0) -- and one of its five tests is the exit code of that old command. |
| `test_docs.py` | The words the README quotes against the words the code prints: round 209 added `TestTheFourLists`, which recounts the rows of §1, §5 and §6 of `docs/inventory.md` and the probes against item 164's table -- 8, 25, 9 and 8 since round 246, which also made it the gate of two completeness rules: every body §9.1 counts must be explained in §1, and every `raise NotImplementedError` of the package too; every documented sentence is in the README on one line (so it can be copied) *and* produced by the named source fragment; the section and item numbering of the docs is contiguous; no summary label is longer than the 42 characters the summary pads with; the README's CSV table is `pci_report.CSV_EXTRA_COLUMNS`; the README claims no test count and the API doc's count is the number of tests that file has (round 184 added the check that every ``name()`` the inventory writes is a call this repository has -- three of them were not; round 186 added the check that the paragraph in §4 saying what the unresolvable callables are quotes the block's figures -- it said 214 where the block said 224)  Round 192 added `TestTheLinesTheDocsCite` -- every `module.py:NNN` the README, the four documents and the code's own comments write must name a line that exists and is not blank (264 of them; twelve were stale) -- and the limits that keep the walk honest: an SDK file and the model's same-named modules are not resolved; round 246 added the half round 192 left to the reader -- a name written `like_this()` immediately followed by its own citation must point inside the definition of that name, which five citations did not. |
| `test_apidocs.py` | IDAPython surface audit: every `ida_xxx.name` reference of the plugin must exist in the 9.5 model, removed modules may only be imported in a `try` block, `CHCOL_*` must be resolved through `chcol()`, and the documented constants/flags must be present — including the `SN_*` bits and `MAXNAMELEN` of `name.hpp` (the pre-9.0 numbering must not come back), `is_ident()`, the `FUNC_*` bits the plugin reads (`FUNC_LIB`, `FUNC_THUNK`, `FUNC_LUMINA` — the mock once had `FUNC_LUMINA 0x8000`, which is `FUNC_TAIL` in 9.5), and the rule that function flags are written through `get_func_flags()`/`set_func_flags()` (no `ida_funcs.update_func`, no `.flags \|=` in any plugin source). Round 62 added the same treatment for the rest of the model: the `CH_*`/`CHCOL_*`/`GCRF_*`/`DP_*`/`SETMENU_*`/`AST_*`/`BWN_*` bits of `kernwin.hpp`, the `PLFM_*` processor ids of `idp.hpp`, `DIRTREE_*`/`BADIDX` of `dirtree.hpp` — the mock's numbers for all of these were invented (31 of 169 compared constants disagreed with the headers) — plus the rule that a name the model has but IDA does not (`VNT_DEMANGLED`, `NTF_MAKE_UNIQUE`, `Form.EXECUTE_RESULT`, `BT_UNION`, `SEARCH_UNICODE`, `row_attrs_t`, `Choose.GetSelectedItems`, `is_valid_name`) must stay gone, the documented `SEARCH_*` bits, `chooser_item_attrs_t`, and `validate_name()` (whose Python wrapper returns the validated name or `None`); round 208 enters the entry point's two IDA 7.4 fallbacks (`PLUGIN_DRAW` and `object`) by taking the two names away from the model and reloading the plugin file |
| `test_tables_check.py` | The tables the five documents write, held against what a table is (round 256): a row that does not close, a table with no header under it, a row that is not the width of its header, a `\|` written inside a code span without its backslash, a table inside a fence and a fence left open -- the six shapes the round found in the documents, each one a test and each one a defect a reader could see and no test could |

Every file in the table also runs alone (`python3 -m unittest test_port` from
`tests/`), which is how a broken import or a missing bootstrap shows up early:
`harness` puts `mock_ida/` and the package root on `sys.path`, and the thirteen
files that do not import it (`test_broad_handlers`, `test_hygiene`, `test_inheritance`,
`test_the_calls`, `test_census`,
`test_sdk_check`, `test_sentences_tool`, `test_silent_handlers`,
`test_inventory_check`, `test_rows_check`, `test_the_gates`,
`test_workflows`, `test_tables_check`) read the source or the
tools instead of running the plugin, so they need no bootstrap.

## What is verified

- vftable detection and the exact addresses of every RTTI structure, including
  the three ways a slot must fail to be one (the pointer in front of it is
  misaligned, points into code, or does not point at a data section) and that
  `is_vtable()` and the parser's inlined scan accept the same vftables
- the number and order of virtual methods, including the "stops at a
  non-code slot" rule
- single and multiple inheritance: offsets, `pdiff`/`mdisp`, hierarchy paths,
  CHD flags, the possible constructors/destructors of each vftable
- the structure layouts (TD 16/8, COL 24/20, BCD 28, CHD 16) and that both the
  legacy and the `ida_typeinf` structure backends produce the same result
- that invalid candidates leave the database untouched, and that a database of
  another platform or file format is refused with one warning (whose sentence is
  built from the supported lists) without registering anything in it
- that each compatibility fallback (an API that is missing, renamed or takes
  fewer arguments) really answers, by removing that API from the mock
- that the IDA API calls match the official 9.5 SDK (argument order, the
  documented constants, the two failure conventions of `idc.add_struc`)
- that the Method Classifier's tree is requested the way 9.5 actually reads it
  (the overridden `OnGetDirTree()`/`OnIndexToInode()`, not the `OBSOLETE_*`
  flag bits, which are kept only for older IDAs and must not collide with a
  live `CH_*` bit)
- that the plugin does not depend on a call the 9.5 headers mark
  `IDA_DEPRECATED` where an address-based replacement exists: the four segment
  lookups, the function enumeration, and the function-comment pair (the
  `func_t *` forms stay, as the fallback for older IDAs and, for `get_func`,
  as the deliberate exception)
- that a renamed or missing section does not hide anything: the searched area
  falls back to the segment classes, the summary and the JSON name the same area,
  and a slot's width follows its segment when IDA has not typed it
- that the Qt helpers keep the promise the module makes: without a binding
  nothing raises (they are used from idalib/text mode), and which binding is
  preferred follows the IDA version
- that every step of a run is wrapped on its own: each step is made to fail in
  turn, and the warning names it while the following steps still run (the list
  still opens, the summary still prints, the tree is still built and docked, the
  export still writes)
- that a vftable that only a symbol names is reported without inventing the
  structures it does not have -- and that the dump says so, naming the same
  symbol as the `Symbol` column, for exactly the rows the JSON reports with
  `col: null`: no address in the list, the CSV or the JSON, no
  `COL at`/`TD at` item in the tree, no comment on a structure, no `col_ptr`
  (the slot in front of such a vftable is somebody else's data, so a function
  that loads it is not one of its constructors -- while a class that *has* an
  RTTI pointer still counts that loader), the class name and the methods from
  the vftable itself, the base classes from the types when a PDB knows them, the
  search area of the RTTI scan applying to the symbol pass too (and a symbol
  outside it being named instead of dropped), a symbol that looks like a vftable
  name but cannot be read being named too (a name that is not a vftable name at
  all is not), nothing being said at all with the option off, the library rules
  recognizing a class by its symbol (`std::vector<int>`), the summary calling its
  counter "classes without a binary hierarchy", the summary counting the classes
  whose hierarchy came from the types (and not counting a class whose binary
  hierarchy was readable), what a run says when it finds nothing and the symbol
  pass is off, the one wording of the type-derived hierarchy (`test_facts.py`),
  and the RTTI always winning over a symbol for the same address
- that a vftable whose class hierarchy descriptor is damaged is still reported
  (the locator, the class name and the methods are real): the reason names the
  field, the count is reported as 0, the dump and the tree say "ignored", the
  JSON keeps its keys, and the report, the comments and the tree still work
- that a base class array with many unmapped pointers is reported in one line
- that a limit is not a silent cut-off: a string or a vftable longer than what
  the plugin reads is reported, and so is a vftable symbol that was not searched
  or could not be read, and a class name longer than a folder name is
  shortened with a hash of the full name (two long names do not share a folder)
- the offset bookkeeping of virtual inheritance: which vftable owns a hierarchy
  path, that a path two vftables need is kept by both, that the state belongs to
  the class hierarchy (not to the order of the scan) and that the wording of a
  path (`A (0,-1,0) -> B (8,4,4)`) comes from the same helper as the dump
- JSON/CSV/text exports, including the "nothing to export" paths
- renaming of virtual methods/ctors and the `FUNC_LIB` flag for library classes
- the class half of a demangled name: a template argument written with a space
  after its comma (`Box<std::pair<int, int> >`), Itanium's `(anonymous
  namespace)`, and the return type and calling convention in front of the class
  (round 243: `head.split()[-1]` took the class of `Box<std::pair<int, int>
  >::speak` for `>`, so a template class's constructor was counted as "not a
  name" instead of "a constructor")
- the rules of `lib_classes.json`: an exact name, a prefix and a regular
  expression, the name without its template arguments, a rule value that is not
  a string, a broken pattern (one warning, the other rules still work), a
  missing or malformed file, an empty or white-space-only rule (which would make
  every class library) and a key the plugin does not read (round 241: a
  `"startwith"` list was applied by nobody, in silence)
- the `dirtree` helpers: a recursive walk, a `search_path` subtree, an entry
  the tree cannot resolve (skipped, not an exception) and an inode the tree does
  not know (an empty path, not an exception)
- that a folder is created level by level and only once: the class and tree
  folders are built on a dirtree that refuses a folder whose parent is missing
  (the mock tree creates the levels by itself, which would hide a missing call)
- that a moved function is counted only when the tree shows it in its new folder
  (a tree that refuses the move is not counted and is reported, a tree that
  moves the entry but reports a failure is still counted), and that the order of
  the Method Classifier does not depend on the order of the parse result
- the colors of the Functions chooser are read from whichever column carries the
  address, with a fallback to the built-in colors (and the dark theme one)
- the textual dump of the Output window: every structure is labelled, the
  vftable line carries the same numbers as the chooser row, the RVA, the owning
  class of a base subobject, and the fields that MSVC always writes (COL/CHD
  signature, `cdOffset`, the self pointer, `HASPCHD`, a shared CHD) appear only
  when they deviate from the usual value
- that every vftable of the dump has exactly one line, with the same slot, pure
  and ctor counts as the row of the result list
- that a class IDA cannot demangle keeps its mangled name in the dump and in
  the comment, exactly once
- that a fact is worded once: a base class descriptor, a deviating attribute and
  a deviating locator field read the same in the dump and in the comment, and a
  source scan fails if a module starts wording one of them itself
- that every comment of the pseudocode names what it describes: a reference from
  code is a "possible constructor/destructor" while a pointer stored in data is
  not, and no reference comment can replace the description of a structure
- the summary counters (touching scanned ranges are merged) and the JSON/CSV/text
  reports, and the version the options and the export record declare: a file of
  another version is refused with the number it found (round 183)
- the calls the inventory writes: ``name()`` in `docs/inventory.md` is a function or a class of this repository, or a builtin (round 184: `get_version()`, `menu_state()` and `_verdict()` were none of the three)
- the rules of `lib_classes.json`: no padded entry, no duplicate, no empty one, every pattern compiling (round 182 found `"_AFX_COLOR_STATE "`, which could never match, and the check that had let it through)
- every local link of the documents names a file that is there, letter for letter, and every image under `images/` is shown by one of them (round 183: `images/config.png`, the options form with six of its thirteen boxes, had been abandoned rather than corrected, and nothing read the folder)
- the JSON schema itself: the exact set of top level keys, summary counters and
  vftable/hierarchy entry fields, so a typo (`referers`) or a silently dropped
  field is a test failure
- that `scanned_ranges` in the JSON is the list the text summary prints, and that
  the vftable `Symbol` column of the list and the CSV is the JSON's `symbol`
- that the three exports agree row by row (vftable, class, offset, slots, pure,
  ctors, COL/TD/CHD addresses) and that no summary counter contradicts the
  entries it counts
- that a JSON hierarchy entry carries every field of the descriptor (`index` in
  the base class array, its `type_descriptor`, its `chd`, `contained`, depth and
  pmd values), and that the JSON names the RTTI pointer slot, the symbol of the
  vftable and the addresses that load it
- that verbose mode lists the virtual methods, the ctors and the exact
  instructions that load the vftable (and nothing twice)
- the plugin entry point: creating, reloading and deleting it (term() twice, or
  without a successful init(), must not raise), including that unloading really
  removes the export actions it registered
- the options: the form's defaults are the `pci_config` defaults and the class
  attributes, every option of the config appears in the form and in the README
  options table (and nothing else does), and the folder options go off when
  `ida_dirtree` is unavailable
- the options file a person edits: a key this version does not read is said once
  with the options that are read, and a value that is not `true` or `false` is
  said with the answer used instead -- `"report_only": "yes"` is a read-only file
  whose default is off, which is the opposite of what it says (round 244)
- the export actions of the result list: the three entries, their labels and
  menu path, the context menu of the list, "nothing to export" without data,
  registering twice does not duplicate a menu entry, and that a registration
  IDA refuses is named (one line per action, with the label and the exception,
  said once even when the plugin registers twice) rather than leaving the menu
  entry silently missing -- while a failure to *unregister* stays quiet
- the Method Classifier's tree contract: OnGetDirTree() returns the
  (dirspec, dirtree) pair and OnIndexToInode(n) maps every row index to the
  inode that carries its name (what CH_HAS_DIRTREE requires)
- the annotation coverage: the set of commented addresses is exactly the set of
  structures the parser found (no structure missed, nothing else commented) and
  every comment kind works on its own
- the annotations: the text of the vftable slot, ctor/dtor, method and type
  comments (including the class hierarchy, the base subobject offsets, the
  pure virtual count and the CHD flags), that a second run adds nothing, that
  comments of the user are preserved, that `_purecall` gets no function comment
  and that a shared method lists at most three classes
- that every base class descriptor of the Method Classifier can be reached
  (the `BCD at 0x...` items) and that the CHD item counts the hierarchy entries
- that a vftable row of the tree carries the same offset, flags, entries, pure
  and ctor counts as the row of the result list, and that every slot of the
  result is in the folder of its vftable
- that the hierarchy folders name only the base class flags that say something
  (`HASPCHD` is on every entry, so it is left out; `NOTVISIBLE` is not)
- that a row of the tree always has a name (an unnamed function borrows the
  `sub_` form of its address, so that it can be searched for)
- that the rows of a library class are colored on the tree, like on the list
  (CH_ATTRS + OnGetLineAttr)
- the folder moves of the functions (`mvvm`/`mvcd`) in the Functions and Names
  dirtrees, and the dirtree helpers (`get_full_paths`, `get_abs_path_by_inode`,
  `get_parent_dir_by_inode`)
- the CSV export of a class name that a spreadsheet would evaluate (`=calc`):
  the cell is written with a leading apostrophe, the escape is reported with the
  number of cells (singular and plural), a normal name is neither touched nor
  reported, a number such as `-1` is left alone, the JSON and the text report
  keep the exact name, and the rule itself for every leading character,
  including a value that is already escaped
- the hierarchy taken from the type information: when the class hierarchy
  descriptor of a class is rejected and the database has a type for the class,
  the base classes come from the type (in the order of their subobject offsets,
  with the `class ` prefix stripped), the note says where they came from, the
  dump, the JSON (`hierarchy_from_types`), the Method Classifier and the comment
  of the descriptor all name them, a type without base classes or a database
  without the type changes nothing, and a readable hierarchy is never replaced
- the `BCA` column: it is the last column of the *list* (so every older CSV
  column keeps its index), the cell is the base class array the CHD points at
  and it is the same address the JSON and the text dump print, a locator whose
  `pClassDescriptor` is NULL is not reported at all (which is why the cell is
  never empty), and an array that is not mapped is still named while the
  warning says so -- on the list, in the CSV, in the dump and on the tree
- that the Method Classifier repeats the surfaces it sits next to: the same
  numbers as the list (a blank zero), the `Lib` column with the same three words
  (`lib`, `user`, `unknown`) and the same coloring decision from one function, a
  `TD at 0x...` item with the mangled name, a `BCA at 0x...; skipped: ...` item
  when the array dropped entries, the dump's sentence as the entry of an empty
  `RTTI` folder of a symbol-only class, and no jump for items that have no
  address
- that the library state is a tri-state: `lib`, `user` and `unknown` are the
  same three words in the list/CSV `Lib` cell, in the JSON's `library_state`
  and in the summary (`library_unknown`, so that `library_classes +
  user_classes + library_unknown == classes`), the dump says `library state
  unknown` instead of leaving the word out, `library` stays exactly
  `library_state == "lib"` for readers of older reports, and a result whose
  classification did not run is never reported as all user classes
- that a base class array entry the parser cannot use is counted and named:
  a pointer that names no descriptor, a descriptor whose type descriptor is not
  mapped, and a descriptor whose type descriptor names no class are the three
  reasons (`skipped_base_classes`), each is reported once per array (the third
  one used to vanish without a word), each is reported once per *array* (the
  vftables of a class share one, so a second warning would read like a second
  damaged array) while the counts are stored on every row that reads it, the row
  keeps the descriptor's claim in
  `num_base_classes`/`Entries` and says how many it dropped and why (the dump's
  `skipped:` line, the array comment, the JSON's `base_class_array_problems` and
  the CSV's `BCA Skipped`), the summary counts the classes
  (`base_classes_skipped`), a clean array says nothing anywhere, and a
  symbol-only row has nothing to skip
- that a hierarchy the parser had to ignore says why on every surface: the
  warning, the dump's `ignored, ...`, the Method Classifier item, the array
  comment, the JSON's `class_hierarchy_descriptor.problem` and the CSV's
  `CHD Problem` all carry the same words (`signature 0x1`, the unmapped array),
  and nothing invents a count or an array
- the six columns the CSV appends after the columns of the list: the list's
  columns keep their index (a positional reader keeps working), `RVA` is the
  vftable relative to the image base, `Owner` names the subobject class (the two
  rows of one multiple-inheritance class differ only there and in `Offset`),
  `Mangled` is the type descriptor's mangled name, `Signature` and `CD Offset`
  are the locator fields a script wants as numbers (empty for a symbol-only row,
  which has no locator), `Hier. From Types` is the hierarchy the type
  information gave, `CHD Problem` is why a hierarchy was ignored, `BCA Skipped`
  is how many array entries could not become a base class, and `Abstract` is
  deliberately absent because `Pure` > 0 already says it -- each cell is checked against the JSON row and against the
  dump, and a fixture with the two schemes changed proves the test can fail
- that a type already defined under an RTTI name with a different layout (a
  PDB, or the user) is left untouched: the plugin keeps its own offsets, does not
  type the RTTI bytes, says so once per database, and still reports every
  vftable -- the scan never depended on the types it would have created
- that every IDAPython name the plugin references exists in the 9.5 model
- that every line the plugin prints starts with `[PyClassInformer]`, that `_warn`
  labels an exception as a warning, and that `format_counters()` names only the
  comments it wrote
- that a name can be carried from one database to another build of the same
  binary, and only where the slot means the same thing: the class (by its name,
  or by the mangled name of its type descriptor when the two databases demangled
  it differently) and the slot count, or a base class with the same count
  covered by this database's hierarchy, with the nearest ancestor winning; that the four ways a vftable
  cannot be matched are each named with the reason; that a short method list on
  either side is never matched; that an analyst's name and a name this tool wrote
  are not replaced (a second run writes nothing); that `FUNC_LIB` and the
  hierarchy comment travel, the comment only where this database has no
  hierarchy of its own and never over a comment of the analyst's; and that a
  file which is not a port file is refused before anything is written, and that
  a port file from another architecture is named as such (and not refused), and
  that a key this version does not read is said once per place with the keys that
  object carries (round 242: a misspelled `signature` was the r121 check,
  silently off), while the file is still applied
- that a handler which says nothing is a known exception with a reason: every
  silent `except` in the plugin is on the list of `test_silent_handlers.py` with
  one of the four categories, the list cannot go stale and its counts cannot
  drift from the scan or from the totals the README states (a new silent handler
  fails the suite)
- the plugin entry point (`PLUGIN_ENTRY().init()` registers the action, the
  menu entry and the options form)
- the options dialog: it returns the options of the user, returns nothing on
  Cancel, and disposes the form on both paths (also when a control cannot be
  read); the menu entry uses the returned options, prints `Canceled` and runs
  nothing when the dialog was canceled, and prints a warning (instead of
  raising) when the dialog cannot open

## What is *not* verified

- the real symbol names a PDB gives a vftable: the mock writes the two spellings
  this parser reads, but only a real database shows what IDA actually stores
  (template names, `anonymous namespace` names, a name demangled to
  `const Foo::vftable`), and how `idautils.Names()` looks on a large binary (the
  mock has a handful of names; the real one has hundreds of thousands)
- how a real PDB / type library presents inheritance: the mock models it the
  documented way (`udm_t.is_baseclass()` inside `get_udt_details()`), and only a
  real IDA with a real PDB shows whether the base classes are there, what their
  `udm.type` is and whether the type name matches the RTTI class name exactly
- the real Qt widgets (`ida_kernwin.Choose`, `Form`, docking): the mock only
  records the calls, and whether Cancel/Esc really reaches `Free()`, whether the
  modal loop blocks the plugin like it does in IDA, and how the dialog looks
- IDA's own type application (`ida_bytes.create_struct`, `apply_tinfo`)
- anything that depends on IDA's analysis (function detection, demangling
  quality, xref types)
- Hex-Rays itself: the tests can only prove that a comment was attached to the
  instruction/function that the decompiler reads, not how it is rendered
- how IDA stores the names a port writes: the mock keeps any string, while IDA
  validates a name (`SN_NOCHECK` replaces a character it does not accept), so
  which of `Dog::speak` and `Dog__speak` a real database shows for a composed
  name is not something the suite can say -- and the mangled names of a real PDB
  (`?speak@Dog@@UEAAXXZ`) only exist there
- that two real builds of one binary line up the way the fixtures do: the mock
  builds the classes the test asks for, and a real pair of builds is what the
  checks of `docs/real-ida-checks.md` §9 are for
- performance on multi-megabyte binaries

The mock's `CHCOL_*`/`GCRF_*` numeric values and the demangler are
approximations. The
plugin resolves these constants through `chcol()` and falls back to the raw
mangled name, so the tests describe the behaviour but not the exact IDA output.

Keep the module names and the API surface of `mock_ida/` in sync with the real
IDAPython when a new IDA version is supported.

The model only speaks names IDA has (round 63 checked all 566 of them against
the 9.5 SDK): the 59 that are not in the SDK are the fake database
(`image.py`, `structstore.py`), `UPPER_CASE` state a test can read or set
(`MESSAGES`, `CHOOSERS`, `CHOOSER_ROWS`, `ASK_YN_ANSWER`, …) and
`_`-prefixed helpers. A new invented name would have to look like one of
those three, and `test_apidocs` refuses the specific ones that crept in
(`VNT_DEMANGLED`, `BT_UNION`, `SEARCH_UNICODE`, `row_attrs_t`,
`Choose.GetSelectedItems`, `is_valid_name`, `Form.EXECUTE_RESULT`).
