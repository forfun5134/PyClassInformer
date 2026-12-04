# What only a real IDA can prove

The offline suite (`tests/`) runs the plugin without IDA: it models the
IDAPython surface, builds synthetic MSVC RTTI inside a fake PE and checks the
parser, the report writers and the non-visual parts of the UI. Everything that
depends on IDA itself — how it lays out structures, what a real PDB hands out,
how the widgets behave — can only be confirmed in IDA.

This is the list to walk through in a real IDA, with a real binary and a real
PDB. Each item says what to look at and what to write down if it fails, so a
report can be turned into a test.

## 1. The structures the plugin registers

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 1.1 | The five RTTI structures are registered once and look right | Run the plugin, then open *Local Types* and look at `RTTITypeDescriptor`, `RTTICompleteObjectLocator`, `RTTIClassHierarchyDescriptor`, `RTTIBaseClassArray`, `RTTIBaseClassDescriptor` | The same layouts the dump uses: TD 16 bytes (x64) / 8 (x86), COL 24/20, CHD 16, BCD 28 |
| 1.2 | A same-named type of the database is kept | Import a PDB, then run the plugin twice; check that your own definition of `RTTITypeDescriptor` (if you have one) still exists and that the plugin printed its "kept the type" note once | Your type unchanged, one note per database, the parse still correct |
| 1.3 | Both structure backends agree | With `pyclassinformer.ida_compat.PREFER_LEGACY_STRUCT_API = True` and `False`, compare the dump | Identical output |

## 2. RTTI in the binary

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 2.1 | Every vftable is found | Compare the list with *Names* (`??_7*`), the Functions view and IDA's own vftable type | No class missing; the addresses match the symbols |
| 2.2 | Damaged RTTI is reported, not dropped | Use a binary with a corrupted CHD (or patch one in the database) | The warning names the field, the vftable is still listed, the JSON keeps its keys plus `class_hierarchy_descriptor.problem`, the CSV says `CHD Problem`, and the array comment/dump say `skipped: ...` when entries had to be dropped |
| 2.3 | The comments are where the table says | Look at a vftable, its slots, a ctor/dtor, the pseudocode header, the COL/TD/CHD/BCA addresses | The exact texts of `README.md`, no comment on a structure the parser did not read |
| 2.4 | A second run changes nothing | Run twice, compare the comment counters | The second run adds nothing |
| 2.5 | An array entry that names no class is counted | Point a base class descriptor's `pTypeDescriptor` at a type descriptor whose name bytes are zeroed (patch the string in the database) | One warning names the entry, the dump prints a `skipped:` line, the JSON's `base_class_array_problems.nameless_type_descriptor` is 1, the CSV's `BCA Skipped` names it, `num_base_classes` still holds the descriptor's claim, and the summary counts the class under `base_classes_skipped` |

## 3. A PDB that brings types (round A)

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 3.1 | A type named like a class is *not* replaced | Apply the PDB, note the existing type, run the plugin | The type is untouched, the note appears once, the parse uses the existing type |
| 3.2 | The plugin keeps working with the PDB type | Look at a vftable whose type came from the PDB | The class, its methods and its hierarchy are still reported |

## 4. The hierarchy the types know (round B)

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 4.1 | `udm_t.is_baseclass()` is what IDA really returns | On a class whose CHD is damaged (patch the signature), run the plugin with a PDB applied | The note names the base classes, the dump line is `hierarchy from types: X -> A`, the JSON `hierarchy_from_types` is not empty |
| 4.2 | What `udm.type` holds | `ida_typeinf` console: `tif = ...get_named_tinfo("Dog"); udt = ida_typeinf.udt_type_data_t(); tif.get_udt_details(udt)` | `udm.type.get_type_name()` gives the base class name the plugin prints (write down the spelling: `class Dog`, `Dog`, `ns::Dog`) |
| 4.3 | The names match the RTTI names | Compare the RTTI class name with the type name | Identical text, or write down the difference (namespace, prefix, `std::`) |
| 4.4 | A readable hierarchy is never replaced | A class with an intact CHD and a PDB type | `type_bases` stays empty, no note, the dump prints `hierarchy: ...` from the binary |

## 5. A binary without RTTI (round C)

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 5.1 | The symbols are what the parser expects | *Names* of a `/GR-` binary (or one built with `/GR-`), filter `??_7` | The symbol is `??_7Class@@6B@` or already demangled to `const Class::vftable` (write down which) |
| 5.2 | The rows appear | Run the plugin | The note counts them, the list has the classes, `COL`/`TD`/`CHD`/`BCA` are empty, the JSON has `null` there |
| 5.3 | Template and anonymous names | A class template with virtual methods | Either read through the demangler or named in the "could not be read" note — never silently dropped |
| 5.4 | The referrers are right | Look at the ctor of the class *before* a symbol-named vftable in memory | It is **not** listed as a constructor of the symbol-named class |
| 5.5 | The search area | Switch *All data sections* on and off | The note about symbols outside the searched area appears in the limited case, and the case it mentions is then reported |
| 5.6 | `idautils.Names()` cost | Time a run on a large binary (100 MB+) | Write down the seconds; the pass walks the names once |
| 5.7 | Library classes | A `/GR-` binary with `std::` classes | The rows are colored as library classes, the CSV says `lib`, the JSON `library_state` is `lib` |
| 5.8 | The library classification can fail without lying | Force the classification to fail (temporarily raise in `lib_classes_checker.set_libflag`) and export | The warning names it, the `Lib` column, the CSV and the JSON say `unknown` (not `user`), `summary.library_unknown` counts the classes, the dump says `library state unknown`, and `library_classes + user_classes + library_unknown == classes` |

## 6. The UI

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 6.1 | The result chooser | Open it, sort by every column, press Enter | Jumps to the right address, colors match the Functions view |
| 6.2 | The Method Classifier | Expand a class, a vftable without RTTI, a damaged CHD | The folders of `README.md`, no `COL at`/`TD at` item for a symbol-only row, `base class from types:` rows without an address |
| 6.3 | The dirtree options | Turn `mvvm`/`mvcd` on | Virtual methods and possible ctors/dtors move to `/classes/...`, nothing is lost |
| 6.4 | The options dialog | Open, cancel, open, OK | The form is disposed on both paths, the options of the dialog are the ones used |
| 6.5 | The tree says what the list says | Open the Method Classifier, compare a class folder with its row in the list | The same numbers (`Offset`, `CdOffset`, `Flags`, `Entries`, `Pure`, `Ctors`), the same `Lib` word (`lib`/`user`/`unknown`), the `TD at 0x...` item carries the mangled name, and an item without an address (`base class from types:`, the symbol-only sentence) does not jump |
| 6.6 | The RTTI folder of a symbol-only class | Run on a `/GR-` binary with a PDB | The folder holds the sentence `no RTTI: the class is named by a symbol only` instead of being empty |
| 6.7 | The folder of a short method list | Patch a vftable slot to an unanalysed `.text` address (see 8.3) | The `virtual methods` folder holds the `method walk stopped at ...` item next to the methods it could read, and the item jumps to the slot |

## 7. The exports

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 7.1 | JSON | Export, validate with `python -m json.tool` | `format_version` 13, every key of the documented schema, `null` where nothing was read |
| 7.2 | CSV | Open in a spreadsheet | Same rows as the list, the class names intact, a formula-looking name escaped with an apostrophe |
| 7.3 | Text | Open in an editor | Summary, then the dump of every vftable |
| 7.4 | The export dialog names itself and filters its format | *Export RTTI report as JSON...* (and the CSV/text entries) | The window's title is `Export the RTTI report`, and the file list is filtered to `*.json` (or `*.csv`/`*.txt`); round 79: the third argument of `ask_file()` is the dialog *title* with a `FILTER ` description in front of a newline (apidoc/ida_kernwin.py:236), and a bare mask there was a dialog titled `*.json` with no filter at all |

## 8. The messages (round 45)

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 8.1 | The notes reach the user | Run the plugin on a binary with a damaged structure, watch the Output window | The `[PyClassInformer]` lines appear there (the SDK redirects `sys.stdout` to the output window, see `docs/ida-9.5-api-check.md` §5) |
| 8.2 | The notes can be kept | Start IDA with `IDALOG=idalog.txt`, run the plugin | The same lines are in the file (documented behaviour of the output window) |
| 8.3 | A short method list says so | Patch a vftable slot to an address inside `.text` that IDA has not analysed (undefine it first), run the plugin | One note names the vftable, the slot and the value; the dump adds `walk stopped at 0x...` to the row; the list's `Walk Stopped At` column and the JSON's `method_walk_stopped_at` carry the slot (the CSV carries the column); the Method Classifier's `virtual methods` folder holds the `method walk stopped at 0x... (the slot holds 0x..., which IDA has not made code)` item, which jumps to the slot |
| 8.4 | The note is written once | Run the plugin, open the list and the dump (each walks the vftable again) | One note per vftable, not one per view |
| 8.5 | A normal end stays quiet | A binary with clean vftables | No note at all, `method_walk_stopped_at` is `null` everywhere |
| 8.6 | The search area is the one that ran | With *Only .rdata section*, then with *All data sections* | The summary's `scanned ranges` and the JSON's `scanned_ranges` list `.rdata` for the first and `.rdata`+`.data` for the second -- never a segment that was not read |
| 8.7 | A failure is findable | Force a failure (rename a structure type so the plugin meets a type it cannot extend, or patch a CHD into something that makes a step raise), look at the Output window | The `Warning:` line, its `Type: message` line and an `at msvc_rtti.py:1234 in parse()` line carry the prefix; the raw traceback follows, and the frame the prefixed line names is the one in it |
| 8.8 | A dropped symbol vftable is named | In a database with a PDB, give a `.rdata` address that holds no code a vftable symbol (`??_7Ghost@@6B@`) | One `Note:` names `Ghost`; the JSON's `symbol_vftables_skipped` has one entry with the address, the class, the symbol and `reason: no_readable_method`; `summary.from_symbols` does not count it |
| 8.9 | The boundary check reports itself | In the console, `import ida_bytes; ida_bytes.is_struct = lambda f: 1/0`, then run the plugin | One `Note:` says the end of the vftable could not be checked against the structure types, and only one per run; `structure_check_failed` is `true` in the JSON; every row has `end_check_failed_at` with the slot and the exception (see 8.12); the method lists are otherwise unchanged |
| 8.10 | A capped method list says so everywhere | Not reachable with a real vftable (8193 slots = 64 KB of pointers); in the console, wrap the walk: `import pyclassinformer.pci_utils as q; f = q.get_vtbl_methods; q.get_vtbl_methods = lambda ea, u=None, max_entries=8192: f(ea, u=u, max_entries=2)`, then run the plugin | The dump says `cut at 2 slots`, the Method Classifier `method list cut at 2 slots (the vftable has more)`, the JSON's `method_walk_stopped_at` has `reason: limit` and `max_entries: 2`, the list column and the CSV carry the slot that comes after the cap |
| 8.11 | The CSV and the summary say why a list is short | The console wrap of 8.10 (`max_entries = 2`), then export the CSV and print the summary | The CSV's `Walk Stop Reason` cell of the cut row is `limit` (and `no_code` for a walk stopped at a slot IDA has not made code); the summary block has `vftables with a short method list` and `vftables cut at the slot limit`, both counting the cut rows; `vftable symbols not reported` and `vftable end check` read `0` / `ok` when nothing was dropped and nothing failed |
| 8.12 | A failed end check is per row | The console patch of 8.9, then look at one vftable line, the Method Classifier folder of that vftable, the JSON row and the CSV row | The vftable line ends with `end check failed at 0x...`; the tree has an item `the end of this vftable was not checked at 0x... (...): the method list may include slots that belong to the next structure`; the JSON row's `end_check_failed_at` has that slot and `ValueError: ...`; the CSV's `End Check Problem` says the same; the summary's `vftable end check` counts the vftables, e.g. `failed (2 vftables could not be checked: ...)` |
| 8.13 | A comment IDA refuses is named | Make the `.idb` read only (Write protect the file, or open it without write access), then run the plugin with *Annotate* on | One `Warning: the comment at 0x... could not be written (...)` per kind, the counter line ends with `N comments could not be written.`, and no comment appears in the database |
## 9. Porting the names to another database (rounds 55, 78)

The tool that only the mock has been able to exercise: two databases of the same
program, one with names and one without.

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 9.1 | The port file is written | In a debug build with a PDB (the names are there), *Edit/Plugins > PyClassInformer: Save the RTTI names for another database...*, accept the default name | `Names of N vftables saved to ... (from C:/samples/...)`; `python -m json.tool` accepts the file; `format` is `pyclassinformer-port`, `format_version` 1, and the `vftables` list has one entry per row of the list |
| 9.2 | The slot names are the names of the database | Pick a class with demangled method names, read its `methods` | Every `name` is the string IDA shows for that function (mangled when the database keeps mangled names), `method` is its method part, `pure` is true for the `_purecall` slots; `mangled` is the string of the type descriptor (`.?AV...`) and `class` the demangled spelling of this database |
| 9.3 | A short method list is not a count | Port a database in which a slot points into `.text` at an address IDA has not analysed (8.3), then open the port file | That entry has `"complete": false` and `walk_stopped_at` with the slot; nothing else changes |
| 9.4 | The names are applied | Open the other build (release, no PDB), *Apply the RTTI names of another database...*, read the plan, answer Yes to `Apply the names of N vftables from <file> to this database?` (the question comes *after* the plan) | The plan line counts the vftables by class name and by base class, the output names every vftable that cannot be matched with the reason, and the counter line says what was written. The functions of a matched vftable carry the port file's names in the Functions window |
| 9.5 | A sub-class is matched through its base | A newer build that adds a sub-class of a class both builds have, with the same number of virtual methods | The plan counts it as "through a base class"; its functions are named `Sub::method` (the name of *this* database's class), and the class name in the port file is named in the plan only |
| 9.6 | Nothing is guessed | A class whose slot count differs, a class that is not in the port file, a vftable whose walk stopped | Each one is in the "cannot" list with its own reason (both counts, or the class, or the slot); no name of these was written |
| 9.7 | An analyst's name is kept | Rename one matched function by hand (`n`), then apply the port file | The counter line says `1 kept their name`, the hand-made name is still there |
| 9.8 | A second run writes nothing | Apply the same port file twice | The second run counts `already named` and writes nothing (`renamed` is absent from the line); the Functions window is unchanged |
| 9.9 | The hierarchy comment fills a gap | In a database whose class hierarchy descriptor is damaged (or a vftable only a PDB symbol names) but with no type for the class, apply a port file whose class hierarchy is complete | The vftable has the repeatable comment `[PyClassInformer] hierarchy from <file>: <base classes>` (the *repeatable* comment, not the one the plugin writes for the slot), and the plugin's own comment of the slot is untouched |
| 9.10 | The comment is not replaced | Put a repeatable comment on the vftable by hand, then apply | The comment is still exactly yours, the counter says `1 (hierarchy comment of the analyst's)` |
| 9.11 | A different hierarchy is said | Two builds where the same class name derives from a different base | One `Warning: <class> derives from ... in the port file and from ... in this database; its names were applied anyway` per class, at most five then a count |
| 9.12 | A wrong file is refused | Point the apply entry at a text file, at another tool's JSON, and at a report whose `format_version` is higher than this plugin reads | `Warning: ... is not a port file this version can apply: ... (and it is not a report of this plugin either: the report was written by a newer version (format_version 14, this version reads 13))` (or `could not be read as a port file`), and nothing in the database changed |
| 9.13 | The plugin can be reloaded | Unload and load the plugin (*File > Script file* is not needed; `Ctrl-Shift-W` then re-open the plugin, or restart IDA) | The three port entries and the three export entries are in *Edit/Plugins* again (the module is still in `sys.modules`; the entries are registered by `init()`, not by the import) |
| 9.14 | The library flag travels | Port a database in which `std::vector` was classified as a library class (the colour and the `Lib` column say `lib`) into a database whose `lib_classes.json` would not classify it | The functions of the matched vftable carry `FUNC_LIB` (they are coloured as library methods and the Functions chooser shows them in the library colour) |
| 9.15 | A class is found under its mangled name | Two IDBs of the *same* binary, one created by an IDA version that demangles a type descriptor to `Dog` and one that shows `class Dog` (or a database where the analyst renamed the type descriptor's symbol) | The plan counts it as `1 by the mangled type name`, the names are written under the spelling of the database being named, and no `Warning: ... derives from` is printed for it |
| 9.16 | The analyst's comments travel | In the database with names, put an item comment on a matched vftable (`;`) and a comment on one of its methods, then save the port file and apply it in the other database | The vftable carries the item comment, the method carries the comment (and the repeatable one, if you wrote it), the counters say `N comments carried`, and the text is **not** prefixed with `[PyClassInformer]` |
| 9.17 | The plugin's annotations do not travel | In the database with names, run the plugin (Alt-Shift-L) so the vftables and methods are annotated, then save and apply | The port file has no `comment`/`repeatable` text that starts with `[PyClassInformer]`, and the other database's own annotations are unchanged |
| 9.18 | A local comment is not replaced, an annotation is | In the receiving database put a comment of your own on one matched vftable and leave another one annotated by the plugin, then apply | Your comment is exactly as you wrote it (`1 (comment of the analyst's kept)`); the annotated one now holds the port file's text (`1 annotations replaced`); a second run says `N (comment already there)` and changes nothing |
| 9.19 | The preview entry | *Edit/Plugins > PyClassInformer: Preview the RTTI names of another database...*, pick the port file | The header line, the plan and the unmatched list are printed, the counter line says `Would port the names of ...`, no question is asked, and nothing in the database changed (compare a function name and a vftable comment before and after) |
| 9.20 | The header of the file is shown | Any of the two reading entries | The first line says `Port file of <input file> (<architecture>, <N> vftables), written by PyClassInformer <version> on <date>`; a file with a hand-removed `input_file`/`plugin_version` still prints the parts that are there |
| 9.21 | Another architecture is said | Save a port file in an x64 database, apply it in an x86 one (or the other way round) | Before the plan: `Warning: the port file was written in an x64 database, this one is x86: ...`; the port goes on -- the warning is not a refusal |
| 9.22 | A PDB name is carried as it is | A debug build with a PDB (the database keeps *mangled* names: check *Options > Demangle names*), save the port file and apply it in a build without names | The functions get exactly the mangled strings of the port file (`?speak@Dog@@UEAAXXZ`), IDA shows their demangled form, and the counter line says `N renamed` |
| 9.23 | A PDB name of a sub-class keeps the signature | A newer build that adds a sub-class of a class both builds have, the source database with mangled names | The sub-class's methods are named `?speak@Puppy@@UEAAXXZ` (the class component rewritten, the signature untouched) -- not `Puppy::speak` |
| 9.24 | A database that only a PDB names is a source | A release build **without RTTI** and with a PDB: run the plugin, then *Save the RTTI names...* | The port file lists the classes the PDB names (one row per vftable symbol, `mangled` empty, `bases` from the type information), and applying it in a database that has the classes gives the methods their PDB names |
| 9.25 | A local PDB name is not replaced | In the receiving database, one matched function already has a name from *its* PDB | The counter says `1 kept their name`; the function still has the name of its own build (which is the better one) |
| 9.26 | A name the tool may not write is counted, not dropped | In the port file, change one slot name of a base class by hand: `Dog::operator=` (or a mangled operator `??4Dog@@QEAAAEAV0@AEBV0@@Z`), and apply the file in a database that has a sub-class of `Dog` | The counter says `1 could not be named here` (not `1 had no name in the port file`), the sub-class's function keeps the name it had, and the class that has the name still gets it |
| 9.27 | A constructor of another class is not renamed | Change one slot name of the base class to `Dog::Dog` by hand, apply | Nothing is written for that slot (`1 constructor of another class`), never `Puppy::Dog` |
| 9.28 | A name this database cannot keep is not written | In the port file, change one slot name to `Dog::speak now` (a space) or `Dog::speak(int)`, and apply it -- also for the class that has the name | A warning names it (`the name ... would be stored with '_' in it here`), the function keeps the name it had, and the counter says `could not be named here` |
| 9.29 | The library flag is written through the documented call | Apply a port file whose class is a library class, then look at the Functions window (library functions are shown in the library colour) | The functions are marked as library, the counter says `N marked library`, and no `func_t.flags` shortcut is involved (`ida_funcs.set_func_flags()`, funcs.hpp:917) |
| 9.30 | The class tree shows up on 9.5 | *Edit/Plugins > PyClassInformer* (Alt-Shift-L), then open the result window's tree | The classes are shown as a tree (folders per base class), not as a flat list: `CH_HAS_DIRTREE` is `0x02000000` (`OBSOLETE_CH_HAS_DIRTREE`, kernwin.hpp:3258) and only the Python shim's alias makes the name exist (pywraps/py_kernwin_choose.py:443) |
| 9.31 | The method list is a multi-selection table | Select two rows of the result chooser and use the context menu on both | Both rows are acted on (`CH_MULTI` = `0x4`, kernwin.hpp:3211) and a row's colour follows `CH_ATTRS` (`0x20`, :3219) |
| 9.32 | The segments are read through the documented calls | A normal PE with `.text`/`.rdata`/`.data`: run the plugin and open the report (*View > result*, the area line at the top) | The area is still `.rdata` plus `.data`, and the class list is the same as before the change -- `get_segment_info()` (segment.hpp:1012) has to fill name and class because they are asked for with `GSI_NAME`/`GSI_SCLASS` (`0x1`/`0x2`, :996-999) |
| 9.33 | A renamed or packed binary still gets its CODE and DATA segments | A sample whose section names are not `.text`/`.rdata`/`.data` (a packer usually renames them) | The plugin still finds the vftables: the class-based fallback reads the *class* of every segment through `segment_info_t::get_sclass()` and compares it with `CODE`/`DATA`; the area is reported as what it scanned |
| 9.34 | The library colour still comes from IDA | A database with a library class (or apply a port file whose class is marked library), then compare the row colours with the Functions window | The library rows are painted with the colour the Functions chooser uses -- the plugin reads it back after enumerating the functions with `get_func_ea_by_num()`/`get_func_flags()` (funcs.hpp:865/884) instead of the deprecated `getn_func()` |
| 9.35 | The annotator still writes function comments | *Annotate* on a parsed database, then look at a method's function comment (repeatable off) | The comment is there and starts with `[PyClassInformer]`; on 9.5 it went through `set_func_cmt_ea()` (funcs.hpp:968) rather than the deprecated `set_func_cmt(func_t *, ...)`; in an older IDA (7.x/8.x) the comment is still written through the `func_t *` fallback |
| 9.36 | The class tree shows up because of the callbacks, not the flags | Open the Method Classifier (the result window's tree). Then, in a scratch copy of `mc_tree.py`, set `TREE_FLAGS = 0` and load the plugin again | The classes are still shown as a tree on 9.5 -- `CH_HAS_DIRTREE`/`CH_TM_FULL_TREE`/`CH_NON_PERSISTED_TREE` are `OBSOLETE_*` bits there (kernwin.hpp:3258/3261/3274) and the wrapper sets the feature from the overridden `OnGetDirTree()` (py_kernwin_choose.hpp:302/320). With `TREE_FLAGS = 0` **and** `OnGetDirTree`/`OnIndexToInode` removed the list goes flat, which is the control case |
| 9.37 | The Functions-chooser colours are read with the documented `what` argument | A normal PE with a library function or two: run the plugin, then *Edit/Plugins > PyClassInformer* and look at the colour of a library row in the result (or run `get_func_colors.get_gen_lib_func_colors()` from the console) | The library colour is IDA's own. `get_chooser_rows(cri, "Functions", 0)` asks for **row index 0** (kernwin.hpp:7458: "either one of the GCRF_ flags, or a row index") as a probe, then the same vector is filled with `GCRF_ALL`; if IDA *appends* instead of replacing, the vector holds row 0 twice -- check that `len(cri)` is the number of functions and not that plus one, and that `get_gen_lib_func_colors()` still returns the two colours |
| 9.38 | `get_func_start()` answers what `get_func(ea)->start_ea` used to | In a database with a function that has tail chunks (`Edit/Plugins > PyClassInformer`, or any `sub_` with a chunk): run `[hex(get_func_start(ea)) for ea in ...]` from the console next to the old `get_func(ea).start_ea` | The two lists are equal for every address in every function chunk, including a tail chunk (`funcs.hpp:818` promises the owning function's start) and an address with no function (`BADADDR`, :820). The model answers the same way, and the plugin's 13 former call sites only ever read `.start_ea` or asked `is not None` (§4.29) |
| 9.39 | `apply_tinfo()` with `TINFO_DEFINITE` refuses a type that does not fit | In a database with a defined structure, run `ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE)` on an address whose bytes do not fit `tif`, and the same on one that does | `False` for the first and `True` for the second. `TINFO_DEFINITE 0x0001` is "this is a definite type" (typeinf.hpp:2804) and `TINFO_GUESSED 0x0000` is the opposite (:2803); the model has no guessed-versus-definite notion, so it applies the type either way (§4.30), and the plugin (`ida_compat.py:749`) only ever sees the success case in the suite |
| 9.40 | A report is a source | Point the apply entry at the report the *other* database exported (round 78: *Export RTTI report as JSON...*, `*_pci.json`), after that database is closed | `report.json is a report of this plugin, not a port file: its names are used.` before the header, then the usual plan, question and counters; the functions get the names the report has for their slots |
| 9.41 | A report carries no comment | Same run, with the report's JSON next to the output | The counters have no `comments carried` (a report never had the analyst's comments), the receiving database's own comments are untouched, and every other fact of the match (class, offset, slot count, bases, mangled name, library flag) is the one *Save the RTTI names...* would have written for the same database |
| 9.42 | A converted file says so | Any of the two reading entries on a report | The header ends `... on <date>, converted from a report.` |
| 9.43 | A short list of a report stays short | The report of the database of 9.3 (a slot points into `.text` at an address IDA has not analysed) | That vftable is in the cannot list with its reason: the conversion marks a row complete only when neither the walk nor the end check stopped (the tail of a list whose end check raised may belong to the next structure) |
| 9.44 | The name of the file you picked last is offered again | Preview a port file, then open the apply entry; then apply a file and open the preview entry | The file dialog proposes the *name* of the file just used (`defval` is "The initial file name or wildcard, or None", apidoc/ida_kernwin.py:246, so the directory is IDA's to remember); a first run proposes `<input file>_pci_port.json` |
| 9.45 | The port dialogs name themselves and filter JSON | *Save the RTTI names...* and *Apply the RTTI names...* | The title is `Save the RTTI names for another database` / `Select a PyClassInformer port file (or a report of this plugin)`, and both file lists are filtered to `*.json` -- the `FILTER ` description is in front of a newline of the same argument (apidoc/ida_kernwin.py:236); a title that reads `*.json` and a list of every file is the round-79 defect |

## How to report

For each failing item, write down: the IDA version, the binary (or PDB) shape,
the option set, the exact text or value you saw, and the value you expected.
That is enough to turn it into a test in `tests/`.
