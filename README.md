# PyClassInformer
## Yet Another RTTI Parsing IDA plugin
![PyClassInformer Icon](/pyclassinformer/pci_icon.png)

PyClassInformer is an RTTI parser. Although there are several RTTI parsers such as Class Informer and SusanRTTI, and even IDA can also parse RTTI, I created this tool. It is because they cannot be used as libraries for parsing RTTI. IDA cannot easily manage class hierarchies such as checking them as a list and filtering the information, either.

**PyClassInformer can parse RTTI on PE formatted binaries compiled by MSVC++ for x86, x64, ARM and ARM64**. Since it is written in IDAPython, you can run it on IDA for Mac OS and Linux as well as Windows. You can also use results of parsing RTTI in your python code by importing this tool as a library.

## Usage
Launch it by pressing Alt+Shift+L. Or navigate to Edit -> Plugins -> PyClassInformer.  
Then, select the options. In most cases, the default options should remain unchanged.

### Options

The options form shows one checkbox per option of `pyclassinformer.pci_config` (the
attribute name is the one you pass from Python, `pci_config.pci_config(mvvm=False)`
for example); the form's defaults are exactly the defaults of that class, and a
test keeps the two in step. The search area is the one radio group: it opens on
the answer the run would use -- the default *Only .rdata section* -- and a test
and a check of the SDK's own form classes keep it there (item 99 of the API
check: a radio item has no "off", so the two radios cannot both be written).

| Option (form label) | Configuration | Default | What it does |
| --- | --- | --- | --- |
| Search area: *Only .rdata section* / *All data sections* | `alldata` | off (only `.rdata`) | where the parser looks for RTTI |
| Report only, do not change the database | `report_only` | off | the five options that write -- `annotate`, `rnvm`, `rncd`, `mvvm`, `mvcd` -- are off: the run reports and changes nothing (see "Report only" below) |
| Display RTTI parsed results on the Output window | `rtti` | on | prints the labelled RTTI dump (see the report section) |
| Print a summary of the parsed RTTI data | `summary` | on | prints the counters block above the dump |
| Also list virtual methods and vftable referrers (verbose) | `verbose` | off | verbose mode of the dump: every method, every referrer and every instruction that loads the vftable |
| Display extra analysis result (IDA 7.7 or later) | `exana` | on | shows the Method Classifier tree |
| Create folders for classes and move virtual methods to them | `mvvm` | on | Functions/Names tree: `/classes/<class>/virtual methods/` |
| Move functions refer vftables to "possible ctors or dtors" folder | `mvcd` | on | Functions/Names tree: `/classes/<class>/possible ctors or dtors/` |
| Rename virtual methods | `rnvm` | on | appends the class name to the virtual methods |
| Rename possible constructors and destructors | `rncd` | on | names the functions that load a vftable |
| Add comments to the vftable, the ctors/dtors (visible in the pseudocode) and the RTTI structures | `annotate` | on | the annotations described under "Comments and pseudocode annotations" |
| Also add vftables that only a symbol names (a PDB, RTTI disabled) | `pdbsyms` | on | reports the vftables no RTTI describes, with the class name from the vftable symbol (see "When the binary has no RTTI") |
| Remember these answers for the next run | `remember` | on | writes them to `pci_options.json` next to `pci_config.py`, so the next dialog starts with them (see "The answers are remembered" below) |
| Export a JSON report after parsing | `export_report` | off | writes a `.json` report next to the input file |

The three folder options need the `ida_dirtree` API of IDA 7.7 or later; on an
older IDA they are disabled and the plugin prints a note instead of failing.

### Report only

Five of the options change the database: `annotate` writes comments, `rnvm` and
`rncd` write names, `mvvm` and `mvcd` move functions into class folders. An
analyst who wants the *analysis* without any of that -- a first look at an
unfamiliar binary, or an `.idb` that must stay as it is -- had to untick five
boxes and remember to do it again next time. *Report only, do not change the
database* is those five as one option (`report_only`, item 72 of the API check):

* the dialog **shows** the plan: ticking it unticks the five boxes and greys
  them out, so what the dialog says is what the run does. Unticking it gives
  them back as they were when the dialog opened -- the only values the user can
  reason about -- rather than leaving them off;
* a script asks for the same thing: `pci_config.pci_config(report_only=True)`.
  It wins over an explicit `annotate=True` in the same call, because "report
  only" is the whole meaning of the option;
* the run says it in the Output window --
  `[PyClassInformer] Report only: no name, comment or folder was written to the database.`
  -- and a run without the option says nothing about it;
* the option is remembered like the others, so a read-only run stays read-only
  until the box is unticked. `pci_config.WRITES` is the five, the form disables
  exactly those five, and a test keeps the two the same -- a sixth writing
  option added later cannot be forgotten here. The answers of the last dialog
  go through the constructor when they are read back, so a hand-edited
  `pci_options.json` that ticks a writing option next to this one is still the
  read-only run (item 98 of the API check).

### The answers are remembered

The dialog used to start from the defaults on every run: an analyst who always
wanted the same three boxes ticked them again and again.  The answers are now
written to `pci_options.json`, next to `pyclassinformer/pci_config.py`, and the
next dialog starts with them.  No registry, no database, no Qt setting: the file
travels with the plugin folder, and one plugin folder is one set of answers (the
answers are not per database).

* the file is written **only** when you press OK *and* the *Remember these
  answers for the next run* box is ticked; Cancel writes nothing, and unticking
  the box keeps the run but leaves the file alone;
* it holds a marker and a version -- `{"format": "pyclassinformer-options", "format_version": 1, "options": {…}}`
  -- so a reader can tell one of the plugin's files from another, and a key
  written by a later version is ignored by an older one instead of refusing the
  whole file.  Ignored is not *silent*: a key this version does not read is
  named in one line, with the options that are read, and so is an answer that is
  not `true` or `false` -- a hand-edited `"report_only": "yes"` is not a flag,
  and the default it falls back to is *off*, which is the opposite of what the
  file says:

  ```
  [PyClassInformer] Warning: the saved options in pci_options.json have a key this version does not read ('report_ony'), so it is not applied; the options are alldata, report_only, rtti, summary, verbose, exana, mvvm, mvcd, rnvm, rncd, annotate, pdbsyms, export_report, remember.
  [PyClassInformer] Warning: the saved options in pci_options.json give 'report_only' the value 'yes', which is not true or false, so the default is used: report_only is off.
  ```
* a file that cannot be used -- broken JSON, another `format`, no `options`
  object, a file that cannot be read -- is one warning naming the path and the
  reason, and the dialog starts from the defaults.  A missing file says nothing:
  the first run has nothing to read.  A folder that cannot be written is one
  warning too, and the run goes on;
* the write is not atomic: a crash in the middle of it leaves a truncated file,
  which the reader refuses with the warning above -- the worst case is the
  behaviour before this round.
* from the Python console the same file is `pyclassinformer.pci_config`: `save(config)`
  writes it and `saved()` reads it, so a run started from a script can keep its
  answers as well as one started from the menu. Both take a `path` for a file of
  your own, which is also how the tests keep away from yours.

## Installation
Put "pyclassinformer_plugin.py" and "pyclassinformer" folder including the files under it into the "plugins" folder of IDA's user directory ($IDAUSR).  
If you use IDA 8.5 or later and want to manage this plugin with a directory, make a directory like "pci_plugin" in "plugins", copy "ida-plugin.json" into it as well as the files and the folders above.  The manifest names "pyclassinformer_plugin.py" as its entry point and carries the same version the plugin reports; a test keeps the two in step.

**Updating an old copy.** Replace *both* `pyclassinformer_plugin.py` and the
whole `pyclassinformer` folder: the plugin's modules are loaded from that folder,
and an old module beside a new one is a mix no version was tested with. Restart
IDA rather than only reloading the plugin -- a reload runs the *old* code's
teardown against the new entries (round 103 made that harmless, but the running
copy is still the old one). A new copy does take its own action names back from
the old one (round 104) and registers its handlers again, so a reload of a
*correctly replaced* copy ends with all seven entries and no warning, and the
entries run the code that is loaded now rather than the objects the old copy
registered (round 105). To see which copy is loaded, paste
`import pyclassinformer_plugin as plugin; plugin.report_menu_entries()` into
IDA's Python console: the first line is the version and the directory, and the
lines after it say where each menu entry is (see "Where the entries are" below).

See the URL if you don't know about "$IDAUSR".  
[https://hex-rays.com/blog/igors-tip-of-the-week-33-idas-user-directory-idausr/](https://hex-rays.com/blog/igors-tip-of-the-week-33-idas-user-directory-idausr/)  
[https://www.hex-rays.com/products/ida/support/idadoc/1375.shtml](https://www.hex-rays.com/products/ida/support/idadoc/1375.shtml)

## Requirements
- IDA Pro 7.4 or later (tested on 7.4 SP1 to **9.5**, including every 8.x and 9.x release)
- Python 3.x (tested on Python 3.8, 3.10, 3.11 and 3.12; ``tests/test_hygiene.py``
  holds the 3.8 floor from below -- every file must parse with
  ``ast.parse(..., feature_version=(3, 8))``, no builtin is subscripted as a
  generic, and no name of the table of post-3.8 standard-library names this code
  could reach is used: the modules that arrived later (``graphlib``,
  ``zoneinfo``, ``tomllib``), the calls on *their* module (``math.lcm``,
  ``itertools.pairwise``, ``functools.cache``, ``importlib.resources.files``, ...)
  and the names that cannot be anything else here (``removeprefix``,
  ``is_relative_to``, ``add_note``).  The table is qualified by its receiver on
  purpose: ``os.walk`` and ``ast.walk`` are older than 3.8 and ``Path.walk`` is
  3.12, so a name-only rule would refuse the first two.  A 3.8 interpreter is
  not part of this suite, so this is a floor of *names and syntax*, not a run:
  it refuses what 3.8 refuses and what 3.8 never had, and says nothing about
  what 3.8 would print)

You will need at least IDA Pro 7.4 or later because of the APIs that I use. If you want to use full features, use IDA 8.3 or later. Otherwise, some features will be limited to use or skipped.

**Every sentence the plugin says is a sentence a test names.** A message is a
claim like any other: "Nothing to export: run PyClassInformer first" is all the
export entry says when it does nothing, and a sentence nobody asserts can rot
with every test still green. Round 119 walked the syntax tree for the **112**
``print()``/``msg()`` sentences of the plugin and the modules under
``pyclassinformer/``, split each at the values it fills in, and asked which one a
test names: 78 before, 89 then.  The walk is ``tools/sentences.py`` now, and it
states the numbers: **152** sentences in **15** files, **108** quoted whole,
**27** partly, and **17** with no twelve letters in a test (**10** of them
format skeletons with no words of their own -- "%s", "Done", "Canceled").
``docs/ida-9.5-api-check.md`` item 69 names each one it cannot quote whole and
the reason it cannot; a sentence that joins that list without a reason fails
``--check``, and so does this paragraph when the numbers above and the tool's
disagree.  Round 119 also closed the last **eight** lines no test had executed:
the two ``except`` lines of ``init()``, the note of a session without
``ida_dirtree``, the three folder sentences, and the two structure failures.

## What is new in the IDA 9.5 compatible version
The parsing core was reworked so that it depends on neither the IDA version nor on
analysis settings (see "IDA 9.5 compatibility notes" below). In short:

- **More information**: two new output modes (a summary of the parsed RTTI data,
  and a verbose mode that lists every virtual method, every function that refers
  to a vftable and every instruction that loads it), seven new columns (Entries,
  Pure, Ctors, Lib, COL, TD and CHD), the number of vftables in the titles of
  both widgets, and JSON/CSV/text reports.
- **More accurate**: the RTTI pointer slot right in front of a vftable is now
  recognized (it is named `vtable__<Class>` and considered when looking for
  constructors/destructors), vftable detection no longer depends on xrefs, the
  vftable length is computed deterministically, and the COLs of a class are
  grouped by their type/hierarchy descriptor (this fixes missing or wrong
  "offset" values on some multiple inheritance binaries).
- **More robust**: broken RTTI (invalid signature, NULL `pClassDescriptor`,
  truncated hierarchies, names that IDA cannot demangle) is skipped instead of
  aborting the whole run, and a candidate that is not a COL never modifies the
  database anymore. (A class whose `pClassDescriptor` is NULL is still reported
  when a PDB names its vftable: see the `pdbsyms` option.) A database of another
  platform or another file format is refused with one warning that lists what
  the parser does accept -- a sentence built from the very lists that decide it,
  so the two cannot drift apart -- and nothing is written to that database: the
  RTTI structures are not even registered. A slot only starts a vftable when the
  pointer in front of it is *dword aligned* as well as inside a data section: the
  RTTI structures are aligned, so a stray data pointer that happens to sit in
  front of a code slot no longer makes a vftable. `utils.is_vtable()` (the readable check) and the
  parser (which inlines the same checks for speed) now agree.
- **A damaged hierarchy does not hide the class**: when the class hierarchy
  descriptor of a vftable cannot be used (a non-zero signature, an impossible
  base class count, a base class array that is not mapped), the vftable, its
  class name, its locator and its virtual methods are still reported, and one
  warning says which field made the hierarchy unusable:

  ```
  [PyClassInformer] Warning: the class hierarchy of Animal at 0x140003020 is ignored (signature 0x1). The vftable at 0x140003070 is still reported.
  ```

  The text dump prints the same reason on the `CHD` line
  (`CHD 0x140003020: ignored, signature 0x1`), the Method Classifier names the
  item `CHD at 0x140003020 (ignored, signature 0x1)`, the base class count is
  reported as 0 instead of the value of the damaged field, the JSON carries the
  reason as `class_hierarchy_descriptor.problem` (it keeps its shape: an empty
  `hierarchy` and `all_hierarchy_paths`), and the CSV appends it as
  `CHD Problem`. A base class array that holds many unmapped pointers is
  reported in one line
  (`8 of the 9 entries in the RTTIBaseClassArray at 0x... are invalid and were skipped (first: 0x...)`)
  instead of one line per entry, and once per array
  rather than once per vftable: the vftables of a class share one array, so two
  identical warnings would read like two damaged arrays.
- **A base class the array cannot give is counted, not lost**: an array entry
  whose pointer does not name a descriptor, whose type descriptor is not
  mapped, or whose type descriptor names no class cannot become a base class.
  All three are counted and reported once per array, and the row says how many
  it dropped and why -- the dump on a `skipped:` line, the comment on the array
  (`base class array of Dog: Dog; skipped: 1 entry (type descriptor names no class)`),
  the JSON as `base_class_array_problems` and the CSV as
  `BCA Skipped`. `num_base_classes`/`Entries` stay what the descriptor claims,
  so the two numbers together tell a clean array from a damaged one; the third
  case (a mapped type descriptor that names no class) used to be dropped without
  any word at all.
- **Faster**: type descriptors are parsed once, structures that were already
  applied are not re-applied, and strings are read in one call.
- **No silent cut-offs**: every place where PyClassInformer stops reading -- or
  stops writing -- says so instead of dropping information quietly: a comment
  IDA refused to write is counted and named (it used to be missing from the
  "added N comments" line, which then claimed more than the run did), a vftable that only a
  symbol names but whose region has no code slot, or whose vftable object could
  not be built (both counted in the report), a method list that runs past its vftable because
  the boundary check against the structure types raised, a class name string longer than
  the 8 KB it reads, a vftable longer than the 8192-slot method walk
  (`Warning: the vftable at 0x... is longer than the method walk reads (max_entries = 8192). The slots after that are not reported.`
  -- the row and the JSON then say the list was *cut*, not that the vftable
  ended), a class name longer
  than a folder name may be, or one that holds a path separator (a too-long name
  is cut and a separator is replaced, and either way the folder name is tagged
  with a short hash of the class name, so two classes cannot land in the same
  Method Classifier folder -- round 148), a vftable symbol outside the searched area (only the searched area is
  searched - the note says what it did not look at and how to look at it), and a
  vftable symbol this parser cannot read (a name only a demangler can split is
  not guessed at, but it is named), and a method walk that stopped at a slot
  whose value is inside the code segment but that IDA has not turned into code
  (an unanalysed method pointer: the walk cannot see it, so it says so, because
  a class that shows one method would otherwise look like it has one).
- **The options dialog tidies up**: the form is disposed whether the user
  pressed OK or Cancel (a canceled dialog used to leave the form object behind),
  and a dialog that cannot open at all (no Qt, a broken layout) is reported as
  `Warning: could not show the options (...). Nothing was done.` instead of
  looking like a crash of the plugin.
- **The hierarchy the binary cannot give comes from the types**: when the class
  hierarchy descriptor of a class had to be rejected (a bad signature, an
  impossible entry count, an unmapped base class array), PyClassInformer asks the
  type information — a type a PDB brought in has the base classes of the class as
  members of its UDT — and names them anyway:

  ```
  [PyClassInformer] Warning: the class hierarchy of Dog at 0x14000301c is ignored (signature 0x1). The vftable at 0x140003070 is still reported.
  [PyClassInformer] Note: the base classes of Dog are taken from the type information instead: Dog -> Animal.
  ```

  The list's `Hierarchy` column, the `hierarchy` paths of the JSON and the
  `BCD` rows of the Method Classifier stay as empty as before: they describe the
  binary's structures, and the type information has no BCDs and no CHD. What it
  has is names, so the names appear where names are shown: the `hierarchy from types`
  line of the dump, the `hierarchy_from_types` key of the JSON, the
  `base class from types:` row of the Method Classifier and the comment of the
  rejected descriptor. A readable hierarchy is never replaced by it.
- **Reports the vftables a PDB names when the binary has no RTTI at all**: a
  binary compiled without RTTI still has vftables, and a database with a PDB
  still names them (`??_7Dog@@6B@`, or `const Dog::vftable` once the name is
  demangled), so the class of a vftable is known even when there is no complete
  object locator, no type descriptor and no hierarchy in front of it:

  ```
  [PyClassInformer] Note: 2 vftables named by a symbol only (no RTTI describes them); the class names are taken from the symbols: Dog, ns::Cat.
  ```

  Such a vftable is reported like any other one - the class name, the RTTI of
  the list, the slots, the possible constructors and the comments are all real -
  and only what is not there is skipped. The dump and the text report say *why*
  the structure lines are missing, and which symbol named the class (the name
  the database has now, i.e. the same string as the `Symbol` column and the
  JSON's `symbol`):

  ```
  vftable 0x140003080 (ns::Cat): RVA 0x3080, 2 slots, 1 ctor
      no RTTI: the class is named by a symbol only (const ns::Cat::vftable)
  ```

  Without the line an empty block reads like a parse that stopped instead of a
  class the binary has no RTTI for. The rest of the skipping is: the `COL`,
  `TD`, `CHD` and `BCA` columns are empty, the JSON has `null` instead of an
  invented address (for `col`, `col_ptr`, `signature` and
  `type_descriptor.ea`), the Method Classifier adds no `COL at`/`TD at` item but
  does add the same sentence as its `RTTI` folder entry (`no RTTI: the class is named by a symbol only`),
  so an empty folder cannot read like a parse that
  stopped, and the vftable gets no "vftable of ..."
  comment because there is no RTTI pointer to hang it on (its slots and its
  constructors name the class). The slot in front of such a vftable is not a locator pointer
  either, so a function that loads *that* address is not counted as one of its
  constructors - it belongs to whatever data comes before. The symbol pass looks
  where the RTTI scan looks (the search area option applies to both), and it
  says what it did not look at:

  ```
  [PyClassInformer] Note: 2 vftable symbols outside the searched area and were not reported (search "All data sections"): InData, InData2.
  [PyClassInformer] Note: 1 vftable symbol could not be read and was not reported (a name only a demangler can split): ??_7?$Foo@H@@6B@.
  [PyClassInformer] Note: 1 vftable symbol has no readable virtual method and was not reported (no slot points to code): NotAVftable.
  [PyClassInformer] Note: 1 vftable symbol could not be read and was not reported (building it raised): Dog (ValueError: ...).
  ```

  The last two are the cases a report could not see at all before version 9 of
  the JSON: a symbol that names a region without a single code slot (a stripped
  or zeroed vftable, an alignment), and a symbol whose vftable could not even be
  built. `summary.from_symbols` counts what was reported; the top-level
  `symbol_vftables_skipped` lists what was dropped, with the address, the class,
  the symbol and the reason (`no_readable_method`, or `read_failed` with the
  error), so a reader of the file can look each of them up in the database. A
  JSON report is the only record a user keeps, and "the PDB had no such class"
  must not look like "PyClassInformer could not use it" -- nor may the reader
  have to run the plugin again in an IDA to find out which class it was.

  A symbol carries the class name, so the library class rules (`std::vector<int>`,
  `CWnd`, ...) work for these rows exactly as they do for a class with RTTI: the
  list colors them and the CSV says `lib`. A run that finds nothing says when the
  option is what stopped it, so a binary without RTTI is not mistaken for
  something that is not C++. A vftable that the RTTI describes
  is never replaced by a symbol - the structures are the better source. Turn it
  off with `pdbsyms=False` when you only want the classes with RTTI.
- **Leaves types that come from somewhere else alone**: with a PDB applied (or a
  type the user created), `RTTICompleteObjectLocator` and friends may already
  exist with another layout. PyClassInformer used to replace such a type, which
  silently changed the members of every address that had been typed with it.
  Now a same-named type with a different layout is kept as it is and the plugin
  says so once per database:

  ```
  [PyClassInformer] Note: the type RTTICompleteObjectLocator is already defined in this database with a different layout (it may come from a PDB), so it was left unchanged. PyClassInformer parses with its own offsets and does not type the RTTI structures.
  ```

  Parsing never depended on those types (the offsets come from the layout spec),
  so the result is the same; only the RTTI bytes keep the type they already had.
- **Closer to the code**: the vftables, the constructors/destructors and the
  virtual methods are commented, so the RTTI information (including the class
  hierarchy and the base class subobject offsets) shows up in the disassembly
  *and* in the Hex-Rays pseudocode (see "Comments and pseudocode annotations"
  below). The five RTTI structures are documented in the Local Types view as
  well -- unless a type with that name is already there (see above).

## Features (short)
- Display class names, vftables and class hierarchies as a list
- Display RTTI parsed results on the Output window
- Display vftables, class names, virtual methods, possible constructors and destructors, and class hierarchies as a dir tree (IDA 7.7 or later)
- Create directories for classes and move virtual methods to them in Functions and Names subviews (IDA 7.7 or later)
- Move functions refer vftables to "possible ctors or dtors" folder under each class directory in Functions and Names subviews (IDA 7.7 or later)
- Rename virtual methods by appending class names to them
- Add the FUNC_LIB flag to methods that known classes own
- Rename possible constructors and destructors
- Add comments to the vftables, the possible ctors/dtors and the virtual methods - including their base classes and subobject offsets - so they are visible in the pseudocode, and document the RTTI structures
- Coloring known class names and their methods on the list and the tree widgets (IDA 8.3 or later)
- Print a summary of the parsed RTTI data (number of classes, vftables, virtual methods, abstract classes, library/user classes, classes without a library classification, ...)
- Export the result as JSON, CSV or a plain text report (the CSV has the same
  columns as the list)
- Carry the names to another database (the "Port" entries of the menu): save
  the class names, the slot count, the method names and the comments of the
  analyst to a file, and apply them to the IDB of another build of the same
  binary -- including the classes this database does not have, through the base
  class they share
- Report abstract classes (pure virtual methods) and multiple inheritance flags

## Features in detail
### Default output
![PyClassInformer Result](/images/result.png)
The image above is an example of PyClassInformer result. And the image below is an example of the original Class Informer result.  
  
![Original ClassInformer Result](/images/orig_class_informer.png)  
  
As you see, almost all columns match the original ones.
  
In addition, PyClassInformer has two more columns. One is "offset", which shows the offset of a vftable in a class layout.  
  
Another one named "Hierarchy Order" shows class hierarchy information related to a vftable of a line. The column shows the order of inheritance from the class to the top-most super class.  
  
These are useful for grasping class layouts and class hierarchies. Double-clicking a line navigates to its vftable address as well.

Every column of the list, in order:

| Column | What it holds |
| --- | --- |
| `Vftable` | address of the vftable (the row jumps here) |
| `Symbol` | the name IDA has for the vftable (the same string as the JSON's `symbol`) |
| `Methods` | number of slots in the vftable |
| `Flags` | the class hierarchy flags of the CHD, one letter each: `M` MULTINH, `V` VIRTINH, `A` AMBIGUOUS |
| `Type` | the class name of the COL (the complete object) |
| `Hierarchy` | the classes that share this vftable, the owning class first (`Dog: Animal`); a vftable of a base subobject names that base class (`Base2`) |
| `Offset` | offset of the vftable in the object layout |
| `Hierarchy Order` | the hierarchy paths to the owner, with the `(mdisp, pdisp, vdisp)` of every entry |
| `Entries` | entries of the base class array, the class itself included |
| `Pure` | pure virtual slots (`_purecall`) |
| `Ctors` | functions that refer to the vftable, i.e. the possible constructors/destructors |
| `Lib` | `lib` for a class of a known library, `user` for a class of the user's code, `unknown` when the library classification did not run (neither answer is a fact then) |
| `COL` / `TD` / `CHD` | the addresses of the RTTI structures of the row |
| `BCA` | the address of the base class array (the array itself: the base class descriptors are in the Method Classifier tree); it is shown even when the array turned out not to be mapped, which the warning then says |
| `Walk Stopped At` | where the method walk of the row stopped before the end of the vftable. Empty when the walk reached the end; otherwise `Methods` is *short* (`1` does not mean the vftable has one method) or *cut* at the 8192-slot limit, and this cell is the slot to look at. The dump says `walk stopped at 0x...` or `cut at 8192 slots`, the Method Classifier has an item with the reason, the JSON has `method_walk_stopped_at` (`slot`, `value`, `reason`, `max_entries`), and the CSV carries this column and `Walk Stop Reason` -- the cell is an address either way, so the file needs the word to tell a cut list from a stopped walk. |

The same words are used by the text dump and by the Method Classifier, so a row
can be read in any of them. The CSV export writes these columns first and then
appends the facts that only a file needs (`RVA`, `Owner`, `Mangled`,
`Signature`, `CD Offset`, `Hier. From Types`, `CHD Problem`, `BCA Skipped`,
`Walk Stop Reason`, `End Check Problem`; see
[JSON / CSV / text reports](#reports-json--csv--text)).

#### Where a short method list is visible

A method list can be short for two reasons (a slot IDA has not made code, or the
8192-slot limit), and every surface says which, in its own size:

| Surface | What it carries |
|---|---|
| Output window, one line per vftable | `walk stopped at 0x...` or `cut at 8192 slots`, and a warning line with `max_entries` |
| Result list, `Walk Stopped At` | the slot (a short `Methods` cell next to it) |
| CSV, `Walk Stop Reason` | `no_code` / `limit` (empty when complete) |
| Method Classifier | an item: `method walk stopped at 0x... (the slot holds 0x..., which IDA has not made code)` or `method list cut at 8192 slots (the vftable has more)` |
| JSON row, `method_walk_stopped_at` | `slot`, `value`, `reason`, `max_entries` |
| JSON summary / text summary | `method_lists_stopped`, `method_lists_capped` |

A method list can also be too **long**, and there is one way that happens: the
end-of-vftable check against the structure types raised, so the walk could not
tell where the vftable ends and may have run into the next structure. That fact
has its own surfaces: the vftable line of the dump (`end check failed at 0x...`),
a Method Classifier item (`the end of this vftable was not checked at 0x...`),
the JSON row's `end_check_failed_at` (`slot`, `error`), the CSV's
`End Check Problem`, the summary line `vftable end check`
(`failed (2 vftables could not be checked: ...)`), and one `Note:` per run that
names the first vftable it met. The note is once per run
because the cause is one missing API; the records are per row, because the row
is what a reader checks.

### RTTI parsed results
If you check the Output window, you will also see parsed RTTI information such as Complete Object Locator as COL, Class Hierarchy Descriptor as CHD and Base Class Descriptor as BCD with their addresses. They are useful for checking more details and debugging. Every structure is labelled, so the dump can be pasted into a bug report as it is:  
  

```
vftable 0x1400031c8 (Derived +0x8, vftable of Base2): RVA 0x31c8, 1 slot, 1 ctor
  COL 0x1400031a8: offset 0x8, TD 0x140003038, CHD 0x1400030b8
    TD 0x140003038: Derived (.?AVDerived@@)
    CHD 0x1400030b8: MULTINH, 3 entries, BCA 0x1400030c8
    BCD 0x1400030d4: Derived, mdisp 0, pdisp -1, vdisp 0, TD 0x140003038, 2 contained
      BCD 0x1400030f0: Base1, mdisp 0, pdisp -1, vdisp 0, TD 0x140003000
      BCD 0x14000310c: Base2, mdisp 8, pdisp -1, vdisp 0, TD 0x14000301c
    hierarchy: Derived (0,-1,0) -> Base2 (8,-1,0)
```

The first line is the row of the result list in words: the class, the offset of
the vftable, the class that owns it when the vftable belongs to a base
subobject, the RVA of the vftable (so that it can be matched against a PDB,
dumpbin or another disassembler without arithmetic), the library tag, and the
number of slots, of pure virtual slots and of functions that refer to the
vftable (the "ctors" column of the list).

A field whose value MSVC always writes is printed only when it deviates, which
keeps the dump short and makes the unusual classes stand out: the COL signature
(1 on x64, 0 on x86), `cdOffset`, a self pointer that does not point at the
locator itself, the CHD signature, the `HASPCHD` attribute that every base class
descriptor carries, and the CHD pointer of a descriptor that is not the CHD of
its class. `attributes` prints the flag names (`MULTINH`) instead of the raw
value and adds the value only for the bits it has no name for (`0x80`).
`hierarchy` shows how the vftable sits in the class hierarchy and is left out
when the class has no base class; when the binary had no hierarchy to show, a
`hierarchy from types` line names the base classes the type information knows
(`hierarchy from types: Dog -> Animal`). Like the list, the dump carries the numbers of
every vftable, so the two can be read side by side - a test compares them row by
row.

![Class Hierarchy](/images/class_hierarchy.png)  

You will also see class hierarchies by checking indents of BCDs. For example, CMFCComObject, which is the class for the vftable at 0x530fcc, inherits ATL::CAccessibleProxy. And ATL::CAccessibleProxy inherits three super classes, ATL::CComObjectRootEx, ATL::IAccessibleProxyImpl and IOleWindow. Like this, you can get class hierarchy information as a form of a tree.

### Automatic renaming
PyClassInformer can automatically append class names to their virtual method names. Therefore, you can easily find them by filtering the class name. The image below is a result appending a class name "CDC" to its methods.  

![automatically renaming virtual methods](/images/auto_renmaing.png)  
  
PyClassInformer can also rename functions that refer to vftables to "class name" + "_possible_ctor_or_dtor". The image below is a result. Although some false positives will occur due to inlined ctors and dtors, and dynamic initializers, this feature is still useful to find them.  
  
![automatically renaming possible ctors and dtors](/images/auto_renmaing2.png)  

The class in the name is the one the vftable's locator names -- for a class with
two base classes, the vftable at `+8` belongs to the class, not to the base whose
subobject it is. A constructor or destructor of a derived class writes the
vftable of every subobject it has, and it is named after the most derived of the
classes it writes, and a base is a base even when its short name is the
class's own: `Box<char> : Box<int>` is a chain, and before round 237 the two
were two unrelated classes because `Box` was compared with `Box`. The base is
kept by its whole name for the same reason: `D : Box<int>` has the base
`Box<int>`, not `Box`, so a function that writes the vftables of `D` and of
`Box<char>` -- two instances, two chains -- is not said to write one class's
(r240; before it, that function was named after `D`). A function
that writes the vftables of two classes that are
not in one chain -- the inlined case above, or a body two classes share -- keeps
its name, and the run says once how many it left alone, because a name for it
would be a guess. A class has several functions that write its vftable -- its
constructor, its destructor, the deleting destructors -- and the name is only
one: the first takes it, the others keep the names they had, and the run says
once how many of them it could not name.

The prefix is the class's short name -- `Box<int>` is written `Box::` -- for as
long as one class of the database carries it. When two do, the whole name is
written for both: `Box<int>::possible_ctor_or_dtor` and
`Box<char>::possible_ctor_or_dtor`, because `Box::possible_ctor_or_dtor` is one
address's name and the second instance would be refused it. The folder these
methods are moved into has always been the whole name
(`/classes/Box<int>/virtual methods/`), so the database now carries one class
under one name. A name IDA refuses anyway -- a stale name another address
holds, a character `ida.cfg` does not accept -- is counted and printed (up to
five, then as a count), instead of leaving the function silently unnamed.

### Comments and pseudocode annotations
Renaming answers "which class owns this function", but the question that comes
up while reading a function is "which vftable is this". Therefore every piece
of the parsed RTTI is written back into the database as a comment (this can be
turned off with the "Add comments ..." option):

| Where | Comment | Visible in |
|---|---|---|
| virtual method slot of a vftable | `[PyClassInformer] Dog vtable slot 1: Dog::fetch` (the vftable of a base subobject adds its offset: `Derived vtable (+0x8) slot 0: ...`, a pure slot is marked: `_purecall [pure]`) | disassembly of the vftable, Xrefs view |
| RTTI pointer in front of the vftable | `[PyClassInformer] vftable of Dog (2 virtual methods; Dog: Animal)`, with the pure virtual count when there is one: `(2 virtual methods, 1 pure)`. A vftable that only a symbol names has no such pointer, so this comment is not written (its slots and its constructors name the class) | disassembly |
| instruction that loads the vftable (ctor/dtor) | `[PyClassInformer] vftable of Dog (possible constructor/destructor; Dog: Animal)`; a reference from data is not a constructor and says `pointer to the vftable of Dog (Dog: Animal)` | **pseudocode** (Hex-Rays prints the comment of every statement) |
| function that loads the vftable | `[PyClassInformer] possible constructor/destructor of Dog (Dog: Animal)` | pseudocode header, Functions view |
| virtual method | `[PyClassInformer] virtual method of Dog (Dog: Animal)` | pseudocode header, Functions view |
| complete object locator | `[PyClassInformer] complete object locator of Derived (offset 0x8, flags: MULTINH, hierarchy: Derived, Base1, Base2)`, with `cdOffset` and a foreign `self` pointer when they are unusual | disassembly |
| type descriptor | `[PyClassInformer] type descriptor of Dog (.?AVDog@@)` - the mangled name is the content of the descriptor, and the only handle on a class IDA could not demangle (a class that cannot be demangled keeps its mangled name, and it is printed once) | disassembly |
| class hierarchy descriptor / base class array | `[PyClassInformer] class hierarchy descriptor of Derived (3 hierarchy entries, BCA 0x1400030c8, flags: MULTINH)`, `[PyClassInformer] base class array of Derived: Derived, Base1, Base2`; a descriptor the parser had to reject says why and invents neither a count nor an array: `(ignored, signature 0x1)`, and `(ignored, signature 0x1, base classes from types: Animal)` when the type information knows the base classes; an array entry that could not become a base class is named on the array comment: `base class array of Dog: Dog; skipped: 1 entry (type descriptor names no class)` | disassembly |
| base class descriptor | `[PyClassInformer] base class Base2 of Derived (mdisp 8, pdisp -1, vdisp 0)` - the PMD values say where the subobject is; the entry of the class itself carries `2 contained`, and an attribute beyond the usual `HASPCHD` is named | disassembly, the "hierarchy" folder of the Method Classifier (every node has a jumpable `BCD at 0x...` item) |
| `RTTITypeDescriptor`, `RTTIClassHierarchyDescriptor`, `RTTIBaseClassDescriptor`, `RTTIBaseClassArray`, `RTTICompleteObjectLocator` | description of every field | Local Types view (type comment) |

**The inheritance is part of the comments**, not only of the list and the tree.
For a class with one base the comment repeats the `Hierarchy` column word for
word (`Dog: Animal`); in general the comment always names the *whole* class
hierarchy in the order of the base class array (`Derived: Base1, Base2`), while
the column names only the classes that share the vftable of that row - so for
the vftable of a base subobject the column says `Base2` and the comment still
describes the whole class, and it adds the subobject:

```
[PyClassInformer] virtual method of Derived (Derived: Base1, Base2; subobject: Base2 at +0x8)
```

so a method seen in the pseudocode of the *primary* vftable of `Derived` and a
method seen through the `Base2` subobject can be told apart at a glance. The
CHD flags (`MULTINH`, `VIRTINH`, `AMBIG`) are added to the locator comment.

The wording of a field is defined once (`msvc_rtti.pmd_text()`, `contained_text()`,
`attributes_text()`, `signature_text()`, `cd_offset_text()`, `self_text()`,
`mangled_note()`), and both the textual dump and the comments call it, so the two
surfaces cannot drift apart again.

Virtual inheritance is the case where a base class subobject is shared by several
vftables: its entry of the base class array carries no offset of its own (`mdisp`
stays 0) but a vbtable hop (`pdisp`, the vbptr, and `vdisp`, the slot), so the
array cannot tell the vftables of a class apart by offset. `fix_offset_final()`
reads the answer from the array itself: the class's own vftable carries every
virtual base of the object, and `vi_offsets()` gives each virtual base of the
array one vftable -- the *first* one that has its subobject's start inside it,
which is the offset the bases it contains state, and ``None`` where the array
states none, so the next vftable no entry claims is the last resort;
`is_path_added()` then keeps one copy of a path per offset. Nothing is
remembered between the vftables of a class, so the order the scan finds them in
cannot change the answer - until round 275 a per-class table did remember, and a
class with two virtual bases lost the second one (it appeared on no surface at
all) while the vftable of the second base was named after the first.
`harness.VI_CLASSES` builds that layout, in the shape MSVC gives it on x64, so
the image tests cover it as well as the unit tests of the offset logic.

A path does not always end *at* the virtual base: a virtual base may have a base
class of its own (`V2 : P` in `D : virtual V1, virtual V2`), and then the last
entry of the path is a plain class whose `mdisp` is `V2`'s offset -- the only
place that offset appears in the array, because `V2`'s own entry says 0.  The
subobject at `+0x18` is `V2`'s all the same: `vi_hop()` looks for the deepest
entry of the path that has a hop, and the comment, the list's `Hierarchy` cell,
the CSV's `Owner`, the JSON's `owner` and the tree's row name `V2`.  Until round
276 the last entry decided it, so the vftable of `V2` kept no hierarchy at all,
its row read `D`, and the path of `V2` was filed under `V1`.

A virtual base may also have **more than one vftable of its own**: in
`V2 : A, B` (with `B` declaring a virtual method of its own) the subobject of
`V2` at `+0x18` holds `A`'s vftable there and `B`'s at `+0x20`, so the object
has four vftables and the array two hops.  Counting one vftable per hop gave the
last two to the hops, which left the vftable of `V1` with no path, named
`+0x18` after `V1` and `+0x20` after `V2` -- three surfaces' worth of wrong
answer on a layout a compiler writes.  The array says where each subobject
starts (the bases inside it state their `mdisp`), so `vi_offsets()` reads the
vftables of the hops off the array, `get_col_bases()` slices a path at the start
of the subobject it belongs to, and `_subobject_owner()` names the class at that
start -- `V1 at +0x10`, `V2 at +0x18`, `B at +0x20`.  `harness.VI_MULTI_CLASSES`
builds the shape; since the array of a class is parsed once per vftable, each
copy carries the class's own list of offsets (`RTTIBaseClassArray.col_offs`),
which is what an annotation made without the parse result needs.

The start of a subobject is not always a vftable.

```cpp
struct A { };
struct B { virtual void b(); };
struct V2 : A, B { };
```

`A` sits where `V2`'s subobject begins and `B`'s vftable comes behind it, so the
subobject has no vftable of its own and `V2`'s only one sits at `+8`: the hop's own vftable is the vftable at the *smallest* offset of its
contents, and a hop that starts on a base with no virtual method has none -- `B`
keeps the one it declares. That also decides the other rows: a class's single
vftable holds all of its paths only while it is the class's own, at offset 0, so a
class whose only vftable is a base's keeps the paths that sit there. Until round 278
the hop took the first vftable its contents claimed, and both rows of such a class
were named after the wrong one. `harness.VI_EMPTY_BASE_CLASSES` builds the shape.

A virtual base may itself sit inside a virtual base, and then one path crosses
two hops:

```cpp
struct W { virtual void w(); };
struct V2 : virtual W { virtual void v2(); };
struct D : virtual V2 { };
```

`D`'s object holds its own vftable at the start, `V2`'s at `+0x10` (with `V2`'s
vbtable behind it) and `W`'s at `+0x20`, so the array is `D`, `V2`, `W` - two
hops - while the class has a single path, `D -> V2 -> W`, and the vftables of
both hops are on it.  A hop that starts with a plain base of its own hands the
vftable at its offset to that base (round 277), so only a hop with nothing plain
under it keeps the paths of the bases inside it: `vi_hop_positions()` answers
every hop of a path, and a row takes the deepest of them that sits at its
offset.  Until round 279 the path was offered to the vftable of the deepest hop
alone, so the row at `+0x10` kept no path at all: it was named `D` on the dump's
title, the list, the CSV, the JSON and the comment, and the parse warned that it
was dispatching paths it could not place.  `harness.VI_NESTED_CLASSES` builds the
shape.

Two details keep the comments useful instead of noisy:

- the CRT's pure call stub (`_purecall`) belongs to every abstract class, so it
  gets no function comment (the slot and the vftable comment already mark it);
- when one function is a method of many classes, the comment lists the first
  three and adds `and N more` (a shared MFC/STL method would otherwise produce a
  comment with hundreds of names);
- the fields MSVC writes the same way in every valid structure (the signature, a
  zero `cdOffset`, a self pointer that points at the locator, `HASPCHD`) are
  named only when they deviate, exactly like the text dump.

One comment per structure, and nothing else: the tests build a database, annotate
it and then compare the set of commented addresses with the addresses the parser
found (`COL`, `TD`, `CHD`, `BCA`, every `BCD`, the RTTI pointer, every slot,
every instruction that loads a vftable). A structure cannot stay uncommented and
an unrelated address cannot be commented - the same test also proves that each
comment kind can be produced on its own (`comment_locator()`,
`comment_rtti_structures()`, `comment_vftable()`, `comment_slots()`).

Two rules make the annotations safe to use:

- **A comment written by you is never overwritten.** A comment is only replaced
  when it already starts with `[PyClassInformer]`.
- **The operation is idempotent.** Running the plugin twice does not duplicate
  anything: the second run adds no comment, prints nothing about comments and
  leaves the database untouched.

The type comments are written with `tinfo_t.set_type_cmt()` +
`set_named_type(..., NTF_REPLACE)`, the function comments with
`ida_funcs.set_func_cmt()` and the item comments with `ida_bytes.set_cmt()`.
Every call is wrapped so that an unexpected failure only prints a warning
instead of aborting the run.

### Messages
Everything the plugin *says* starts with `[PyClassInformer]`, so one search term
in the Output window finds the status lines and the warnings and nothing else.
The RTTI dump that runs between them is data and stays unprefixed, so that it can
be pasted into a bug report as it is:

```
[PyClassInformer] Starting
vftable 0x1400031c8 (Derived +0x8, vftable of Base2): RVA 0x31c8, 1 slot, 1 ctor
  COL 0x1400031a8: offset 0x8, TD 0x140003038, CHD 0x1400030b8
  ...
[PyClassInformer] added 19 data comments, 6 function comments, 5 type comments.
[PyClassInformer] Done
```

A warning says so in the second word (`[PyClassInformer] Warning: ...`) and the
exception that caused it on the next line. The comment counters say what the run
*wrote*: a comment that IDA refused is named (`...; 2 comments could not be written`),
the first refusal of each kind is printed with the address and the
exception (`Warning: the comment at 0x... could not be written (...)`), and a
comment is not written at all when the existing one cannot be
read -- an unreadable comment may be the analyst's, and overwriting it would be
worse than leaving the address without a comment. The counters are the return
value of `pci_annotate.annotate()`: `comments`, `func_comments`,
`type_comments` (what was written), `skipped` (a comment of the analyst's was in
the way) and `comments_failed`, `func_comments_failed`,
`type_comments_failed` (what IDA refused, with the reason in the warning). Every step of a run is wrapped on its
own -- the parsing, the library classification, the printed list, the summary,
the result list, the extra analysis, both docking calls, the comments and the
export -- and a step that fails names itself (`Warning: printing the summary failed.`)
while the run finishes the rest: one broken step does not cost you the
others. `format_counters()` only names what it
did: a run that wrote no type comments does not mention type comments, and a run
that skipped nothing does not mention skipped comments. A test walks the syntax
tree of every module and fails if a printed line does not start with the prefix.
Not every failure deserves a warning, though: which handlers stay silent, and
why, is the subject of the next section.

### What the plugin swallows

Not every failure deserves a warning: an optional API that is not there, a
fallback value, a colour, a toolbar, teardown. Those handlers exist, and they are
counted rather than trusted: `tests/test_silent_handlers.py` walks the syntax
tree of every module and finds each `except` whose body only passes, returns,
breaks or continues -- a handler that says nothing. Each one must be on a list in
that test with a category that says why silence is right there:

| category | why the handler may say nothing | example |
| --- | --- | --- |
| `probe` | an optional API is asked for, and its absence selects another path | `ida_compat.has_module("ida_struct")` |
| `fallback` | the value is defaulted, and the caller reports it or has nothing to add | `msvc_rtti.func_name()` answers `""` |
| `cosmetic` | a colour or a toolbar; the plugin works without it | `qtutils.set_toobar_visible()` |
| `cleanup` | teardown: unhooking, unregistering | `qtutils.enable_toolbar_t.__del__` |

A new silent handler fails the test until it is either given a message or put on
the list, and the list fails the test when it goes stale. 98 handlers in 73
functions are on the list today, in the package and in the file IDA loads; the test checks those two numbers against the
scan, so this sentence cannot drift away from the code.  The same walk reads the
rest of the repository, one folder per round: the tools that say everything
about the package (six handlers, round 189) and the suite itself -- `tests/*.py`
and the model it runs against (four, round 190) -- with the rule that *every*
`.py` file of the repository is read by one of the three walks, so a silent
`except` cannot hide in a folder nobody thought of. A silent handler in a test
is the worst place for one: it is a test that can stop testing and go on
passing.

Handlers that used to be silent now speak, because what they hid was visible --
two of them in `ida_compat.apply_struct()` in round 102, where the two
`except: pass` around `del_items()` and `create_struct()` also threw away the
answer a `bool` return gives. `pci_chooser.register_export_actions()` names the export action IDA
refused to register -- an entry missing from the plugin menu would otherwise have
no explanation -- one line per action, and it does not repeat itself when the
plugin registers twice. The context-menu handler says once per session that the
export entries could not be added to the right-click menu of the list, and that
they are still in the plugin menu. Failing to *unregister* at shutdown stays
silent: nothing the user can see is missing.

### Virtual method classification (<= IDA 7.7)
The detected methods are moved to each class folder in Functions and Names subviews.  
> [!NOTE]
> This is only available IDA 7.7 or later.
  
If IDA refuses to mark a matched function as library code, one warning says which
function, at most five of them, then the count: the class stays user code, and a
run that said nothing about it would look like one that worked. What is read is
the `\return success` of `set_func_flags()` (funcs.hpp, line 915); the port
file's `library` rows read the same answer.
  
![method classifications](/images/classification.png)  
  
PyClassInformer also displays a new widget named "Method Classifier". It lists all detected classes, vftables, virtual methods and possible constructors and destructors, and class hierarchies at once as a form of a tree.  

![method classifier](/images/method_classifier.png)  

> [!TIP]
> Class hierarchies are represented as directories in Method Classifier.
> IDA 9.5 reworked the quick filter (typing in a list filters its *entries*), but
> a directory name is still not guaranteed to be matched. To search the
> directory names themselves, use the text search feature (Ctrl+T (find first
> text) and Alt+T (Find next text)) - for example, input a class name, a single
> space, and a parenthesis like "CWinApp (".
>
> Every hierarchy node also contains a `BCD at 0x... (TD 0x...)` item, and that
> *is* an entry: the directory itself cannot be double clicked to jump, but this
> item jumps to the base class descriptor (which carries a comment describing
> the base class and its PMD values) and it can be filtered; the type descriptor
> it points at is in the item name, so the base class' own TD is one reference
> away. The `CHD at 0x...` item says how many entries the hierarchy has (or why
> the descriptor was ignored), a `TD at 0x...` item carries the mangled name of
> its type descriptor (searchable, and the same string the dump prints), and a
> `BCA at 0x...` item names the entries the array could not give
> (`BCA at 0x1400030c8; skipped: 1 entry (invalid pointer)`).
>
> When the method walk of a vftable stopped too early (a slot holds an address
> inside the code segment that IDA has not made code), the `virtual methods`
> folder lists fewer methods than the vftable has: a
> `method walk stopped at 0x... (the slot holds 0x..., which IDA has not made code)`
> item then says where the walk ended, and it jumps to that slot. The
> list's `Walk Stopped At` column, the dump and the reports carry the same
> address.
>
> The rows of the tree are the rows of the list in a folder, with the same
> numbers (`Offset`, `CdOffset`, `Flags`, `Entries`, `Pure`, `Ctors`) and the
> same library state in a `Lib` column (`lib`, `user` or `unknown`, the three
> words of the list and the reports). Items that have no address of their own
> (a base class only the types know, the sentence of a symbol-only class) do not
> jump when they are double clicked: there is nothing to jump to.
>
> A class with several vftables (multiple inheritance) gets one folder per
> vftable, named with the offset of the class (`vtable__Derived for Base2 (+0x8)`,
> `virtual methods/for Base2 (+0x8)/`), and its second locator is
> listed as `COL at 0x... (+0x8)`, so the items of the primary vftable and of a
> base subobject can be told apart. When the hierarchy of such a class could not
> be read (a base class array that is not mapped) there is no base class to name
> the subobject by, and the row is named after the offset alone
> (`vtable__Derived (+0x8)`): one row per vftable either way -- the second one
> used to be dropped, from the tree *and* from its list, because both rows were
> called `vtable__Derived` (round 273).

> [!NOTE]
> This is only available IDA 7.7 or later.

### Known classes detection (<= IDA 8.3)
PyClassInformer can color known class names for easily finding user-defined classes.
The image below is an example of a coloring result.  
You can easily find CSimpleTestApp, CSimpleTestDoc, CSimpleTestView and CSimpleTestCtrlItem are user-defined classes. So you can focus on checking them.  
  
![Class coloring](/images/coloring.png)  

The coloring is also applied to Method Classifier widget. Therefore, you can easily find overridden virtual methods like the image below.  

![Methods coloring](/images/overridden_methods.png)  
  
> [!NOTE]
> The coloring feature is only available IDA 8.3 or later.
  
Known class names are defined in "lib_classes.json". I added many patterns related to STL, which starts with "std::", and several versions of MFC Application with MFC Application Wizard.  
If you find some additional legitimate classes, you can add them to it.  


The file holds three kinds of rules, all of them optional:

```json
{
  "=":          ["CWinApp", "CStringT"],
  "startswith": ["std::", "ATL::"],
  "regex":      ["^ATL::C.*Impl$"]
}
```

- `=` is a case sensitive exact match of the demangled class name;
- `startswith` matches the beginning of the name, so `std::` also covers a
  template argument such as `std::vector<std::pair<int, int> >`;
- `regex` rules are Python regular expressions, tested with `re.match` against
  the whole name (anchor them yourself if you need an exact match).

A rule that is empty, or only white space, is dropped with one sentence naming
its list: an empty `startswith` rule is a prefix of every name and an empty
`regex` rule matches at the start of every name, so one stray `""` would make
every class of the database library code. A key this plugin does not read (a
`"startwith"` typed instead of `"startswith"`) is reported once with the three
keys that are read, and the other lists still work. A rule value that is not a
string is ignored, a broken regular expression is reported once in the Output
window and skipped, and a class name IDA could not demangle (`?AVFoo@@`) is
compared with its template arguments removed. A
missing or malformed file is reported once as well, and simply colours nothing.
The file is read as UTF-8 with or without a byte order mark -- which is what a
Windows editor writes when you add a rule to it, and which `json` alone refuses
with a sentence about a BOM.

The two colours the plugin paints with are IDA's own: it reads the colour of a
library function and of a user function out of the **Functions** window
(`get_chooser_rows()`), so the result matches whatever theme and palette you
use. When that window cannot be read, the plugin uses its built-in colours and
says so once a session -- and a kernel that answers `False` counts as "cannot
be read", not as a Functions window with no rows: the two calls it makes (row 0,
then every row) are both read, and a refused one means the vector holds the
probe's single row rather than the window's rows.

The same rule -- read the answer, say the one line, go on -- covers the two
calls that a run makes before it shows anything at all. `auto_wait()` is called
five times per run
to let IDA finish typing the bytes the parser is about to read; it answers
`False` when the analysis was cancelled (Ctrl-Break), and a cancelled analysis
means those bytes may not be typed yet, so the classes found can be fewer than
the database holds. The run goes on and one line says so, with the reason --
`the analysis was not completed (...), so the RTTI found in this database may be incomplete.`
-- once per run, not once per wait or per scanned range. `set_dock_pos()`
places the result window and answers whether it could; a
refused float or a refused dock now says which step was refused, and the tree
is still usable where IDA put it.

The RTTI structures are typed into the database for the *listing* -- the parser
computes every offset in Python and does not need them -- so a database that
refuses them leaves raw bytes behind and, until round 102, said nothing: all
three answers of `del_items()`, `create_struct()` and `apply_tinfo()`, and the
answer of the `apply_struct()` that wraps them, were thrown away. The run now
ends with one line naming the count, the first structure and what each call
answered, and a structure that the parser's second pass types anyway is not in
that count. Nothing is passed for `create_struct()`'s `force` parameter either:
in 9.5 the only thing it sets is the "this item has a comment" bit
(`calc_dflags`, bytes.hpp:1621).

PyClassInformer also adds the FUNC_LIB flag to the methods that match the list. Therefore, you can recognize they are a part of static linked libraries.  
The following images are before and after PyClassInformer execution. Many known class methods are found and IDA can recognize them as a part of static linked libraries.  
  
![Methods coloring](/images/before_libflag_applied.png)  
![Methods coloring](/images/after_libflag_applied.png)  

### Reports (JSON / CSV / text)
![PyClassInformer Result](/images/result.png)

The parsed data can be exported from the context menu of the result list
(right click), from *Edit -> Plugins -> PyClassInformer: Export RTTI report ...*,
or by checking "Export a JSON report after parsing" in the options. The export
is also available from Python:

```python
import pyclassinformer.pyclassinformer as pci
from pyclassinformer import lib_classes_checker, pci_report

result = pci.parse_rtti()                     # parse without any UI
lib_classes_checker.set_libflag(result)       # lib / user per class
pci_report.export(result, "report.json")      # .json / .csv / .txt
```

**Where the export dialog starts.** The dialog asks for a file name, and the
folder is the one you last exported to: it is written to `pci_export.json`, next
to `pci_config.py`, after every export that succeeded, so a second export is a
name and Enter rather than a walk through the tree again. A record that cannot
be read -- broken JSON, another `format`, no folder in it -- says so once, and a
record that cannot be written says so once (once per file in a session, so six
exports into a read-only folder print one line, not six); in both cases the dialog starts
where IDA puts it, which is what it did before. A folder that no longer exists
is not an error and is silent: the record is right and the disk changed. To
forget the folder, delete the file; the plugin never needs it to run.

The second call is the library classification (*is the class part of a known
library?*, a rules file). The plugin runs it before it reports, so the list, the
summary and the exports of a normal run answer that question. A script that
skips it gets `library_state: "unknown"` and `Lib: unknown` in every row --
neither a library nor a user class -- rather than an invented "user".

The JSON report is versioned (`format_version`) and contains, for every
vftable: the class name, the RVA of the vftable, the class that owns it (for a
vftable of a base subobject of a class with several vftables, `owner` is the
base class, `class` the complete object), the addresses of the COL/TD/CHD/BCA,
the RTTI
signature, the class offset, the multiple inheritance flags, the size of the
base class array (`num_base_classes`, the class itself included), the library
state (`library_state`: `lib`, `user` or `unknown` -- see below) and whether the
class is abstract, the virtual
methods (with a `pure` flag for pure virtual methods), the functions that
refer to the vftable (possible constructors/destructors), the hierarchy paths
and every hierarchy path of the class:

```json
{
  "tool": "PyClassInformer",
  "format_version": 13,
  "generated": "2026-11-08T10:30:00Z",
  "input_file": "C:/samples/sample.exe",
  "imagebase": 5368709120,
  "plugin_version": "1.1",
  "ida_version": "9.5",
  "architecture": "x64",
  "scanned_ranges": [[5368721408, 5368750080]],
  "symbol_vftables_skipped": [],
  "structure_check_failed": false,
  "summary": {"vftables": 812, "from_symbols": 0, "classes": 640,
              "hierarchy_from_types": 0, "vfuncs": 4210, "...": "..."},
  "vftables": [
    {
      "vftable": 5368721600,
      "rva": 12480,
      "class": "Dog",
      "owner": "Dog",
      "symbol": "vtable__Dog",
      "col_ptr": 5368721592,
      "col": 5368721408,
      "signature": 1,
      "offset": 0,
      "cd_offset": 0,
      "self": 5368721408,
      "type_descriptor": {"ea": 5368721392, "mangled": ".?AVDog@@", "demangled": "class Dog `RTTI Type Descriptor'"},
      "class_hierarchy_descriptor": {"ea": 5368721472, "signature": 0, "problem": "", "attributes": 0, "base_class_array": 5368721488},
      "flags": "",
      "flag_names": [],
      "attributes": 0,
      "num_base_classes": 2,
      "base_class_array_problems": {"invalid": 0, "unmapped_type_descriptor": 0, "nameless_type_descriptor": 0},
      "library": false,
      "library_state": "user",
      "abstract": false,
      "pure_virtual_methods": 0,
      "methods": [{"ea": 5368713264, "name": "Dog::speak", "pure": false}],
      "method_walk_stopped_at": null,
      "end_check_failed_at": null,
      "referrers": [{"ea": 5368713296, "name": "Dog::Dog"}],
      "refaddrs": [5368713300],
      "hierarchy": [[{"class": "Dog", "ea": 5368721512, "index": 0,
                      "type_descriptor": 5368721392, "chd": 5368721472,
                      "contained": 1, "depth": 0, "mdisp": 0, "pdisp": -1,
                      "vdisp": 0, "attributes": 64, "flag_names": ["HASPCHD"]}]],
      "all_hierarchy_paths": [{"offset": 0, "path": ["Dog", "Animal"]}],
      "hierarchy_from_types": []
    }
  ]
}
```

`summary` contains the counters of the run (class counters are per class name,
not per vftable): `vftables`, `classes`, `vfuncs`, `unique_vfuncs`,
`pure_virtual`, `abstract_classes`, `ref_funcs`, `multiple_inheritance`,
`virtual_inheritance`, `ambiguous_inheritance`, `library_classes`,
`library_unknown` (classes whose library state was never determined, so that
`library_classes + user_classes + library_unknown == classes`),
`from_symbols` (how many of the `vftables` only a symbol names),
`hierarchy_from_types` (how many classes got their base classes from the type
information), `base_classes_skipped` (classes with a dropped base class entry; every label
of the block is at most 42 characters, so one long name cannot push its number
out of the column), `method_lists_stopped` (the line `vftables with a short method list`: a
short list for either reason) and `method_lists_capped` (the line
`vftables cut at the slot limit`: those of them cut at the limit, a subset), and `user_classes`, plus `no_hierarchy`. The two method-list counters
count vftables, not classes: a short list belongs to one vftable, and a class
with two vftables can have one complete list and one cut list. The counters describe the binary's RTTI: a
hierarchy recovered from the type information does not change `no_hierarchy`,
which is why the line is labelled "classes without a **binary** hierarchy" -
those classes still name their base classes in the dump and in the report. `scanned_ranges` is the list of the address
ranges the parser looked at (the same list the text summary prints), so a report
that says "no class found" still shows what was covered. The text summary also
prints two facts of the run that no counter of the result can hold, because they
belong to the run and not to a row: `vftable symbols not reported` (`0`, or a
count with the reasons, e.g. `1 (1 with no readable virtual method)`) and
`vftable end check` (`ok`, or `failed (2 vftables could not be checked: a method list may include slots that belong to the next structure)`).
It is what the run
*read*, not what the database has: the default search area is `.rdata` only (the
*Search area* option, `alldata`), so `scanned_ranges` lists `.rdata` and stops
there -- `.data` is a valid place for a pointer to point at (`valid_ranges`), but
the default run never looked at it, and a report must not claim more than it
read. With *All data sections* the list is `.rdata` plus `.data`. A packed or
protected sample that renamed its sections (or dropped one of them) still gets an
area: the parser then takes every `DATA` segment (skipping a header segment) and
the first `CODE` segment for `.text`, so renaming a section never hides the RTTI
-- and the list then says every data segment, because that is what was read. A vftable slot takes its width from the segment
it sits in when IDA has not typed it (8/4/2/1 bytes for a 64/32/16/8 bit
segment), which is what the method walk depends on.
`hierarchy_from_types` lists the base classes taken from the type information (a
PDB) when the binary's hierarchy had to be rejected; it is always there and
always empty when the binary could tell. `hierarchy` holds the paths of this vftable (the BCDs with their `index` in the
base class array, their `type_descriptor`, their `chd`, the number of
`contained` base classes and their `mdisp`, `pdisp` and `vdisp`),
`all_hierarchy_paths` the paths of every vftable of the class. `col_ptr` is the
slot in front of the vftable that points at the COL, `symbol` the name IDA shows
for the vftable, `refaddrs` every instruction or pointer that loads the vftable
(the addresses the annotations are written on).

`architecture` is `x86`, `x64`, `arm` or `arm64` (it is derived from the
processor name, not only from the bitness).

`format_version` is `3`. Version 2 changed four things from version 1: the
`summary.class_names` counter is gone (it was always equal to `summary.classes`,
two names for one number), `scanned_ranges` is new, the misspelled key
`referers` is now `referrers`, and the `Symbol` column was inserted after
`Vftable` in the list and therefore in the CSV. They are listed here because a
reader of an older report may look for them. Version 3 added
`hierarchy_from_types` (the base classes a PDB knows when the binary has no
hierarchy to read, see above) and made the structure addresses of a vftable that
only a symbol names `null`: `col`, `col_ptr`, `signature` and
`type_descriptor.ea`, plus a `class_hierarchy_descriptor` that stays `null` and
empty `hierarchy` / `all_hierarchy_paths` lists. Every key of every row is still
there, so a reader that checks `col is null` can tell such a row from a row with
structures. Version 4 added `summary.from_symbols`, the number of vftables that
only a symbol names (a subset of `summary.vftables`), so the summary says how
much of the list came from a PDB before any row is looked at. Version 5 added
`summary.hierarchy_from_types`, the number of classes whose base classes came
from the type information (a subset of `summary.no_hierarchy`, which counts the
classes the *binary* has no hierarchy for). Version 6 added `library_state`
(`lib`, `user` or `unknown`) to every row and `summary.library_unknown` to the
summary, because `library` (a boolean, kept for readers of older reports) says
`false` both for a class of the user's code and for one that was never
classified: the classification is `lib_classes_checker.set_libflag`, and when
that run does not happen (the plugin warns when it fails) the report used to
claim every class was a user class. With the two new keys, `library` is exactly
`library_state == "lib"`, and `library_classes + user_classes + library_unknown`
is `classes` -- the same three words are in the `Lib` column of the list and
the CSV (`lib`, `user`, `unknown`) and in the dump (`lib`, or `library state unknown`
when the question has no answer). Version 7 added
`class_hierarchy_descriptor.problem` and the row's `base_class_array_problems`
plus `summary.base_classes_skipped`: a hierarchy the parser had to ignore, and
base class array entries it had to drop, were only in the warning lines and in
the dump, so a reader of the JSON or the CSV saw a class whose `num_base_classes`
was larger than the base classes it listed, with nothing to explain it. The
`problem` string is the one the dump prints after `ignored, `, the three
counters are the three reasons an entry is dropped, and the CSV appends them as
`CHD Problem` and `BCA Skipped`. Version 8 fixes two things a report claimed
falsely or not at all. `scanned_ranges` is now what the run read: it used to be
built from every data range, so a default run (`.rdata` only) reported
`.rdata`+`.data`, a segment it never opened -- the text summary prints the same
corrected list. And the row's `method_walk_stopped_at` (`null` when the list is
complete, else `{"slot", "value"}`) records a method walk that stopped at a slot
holding an address inside the code segment that IDA has not made code: the
`methods` list is then short, and until now only the warning line said so. The
dump prints it as `walk stopped at 0x...` in the numbers of the row, and the list
has it as the `Walk Stopped At` column (the CSV carries every list column, in
order, so the file has it in the same place); the Method Classifier has an item
in the folder whose list is short. Version 9 added the top-level `symbol_vftables_skipped`
(`{"no_readable_method": n, "read_failed": n}`): a vftable that only a symbol
names is dropped when it has no readable virtual method or when building it
raised, and until now only the warning line said so -- a report then listed
fewer classes than the PDB names with nothing to explain it. Version 10 turned
that object into a list of the dropped vftables (`ea`, `class`, `symbol`,
`reason`, `error`), because a count cannot be looked up in the database, and
added `structure_check_failed`: when the end of a vftable could not be checked
against the structure types, the method lists may include slots of the next
structure, and no row can say that. Version 11 made `method_walk_stopped_at`
say *why* it stopped: `reason` is `no_code` (the slot holds an address inside
the code segment that IDA has not made code) or `limit` (the walk hit
`max_entries`, which the object then carries). The 8192-slot cap used to be
message-only, so a report could not tell a capped list from a complete one; the
dump says `cut at 8192 slots` and the Method Classifier
`method list cut at 8192 slots (the vftable has more)` -- the two reasons never
share one wording. The cap's own warning lost its broken English on the way
(`more than 1 slots`, `the 1th one`): it now names the parameter that can be
raised, `max_entries`. Version 12 closed the last two surfaces that were still
quiet. The CSV appends `Walk Stop Reason` (`no_code` / `limit`, the words of the
JSON's `reason`), because `Walk Stopped At` is an address in both cases and a
script reading the file could not tell a cut list from a stopped walk. And the
summary counts what it lists: `method_lists_stopped` (vftables with a short
method list, either reason) and `method_lists_capped` (those cut at the limit).
The text summary also names two facts that belong to the run and not to a row,
and were until now only in the JSON or in a note that scrolls away:
`vftable symbols not reported` (with the reasons) and `vftable end check`
(`ok` / `failed (...)`). Version 13 closed the last run-level fact that had no
per-row answer: `structure_check_failed` (version 10) says that *some* row may
have a method list that is too long, and until now no row could say which.
`end_check_failed_at` (`slot`, `error`) is that answer, with the CSV's
`End Check Problem`, a vftable line in the dump, a Method Classifier item, and a
summary that counts the vftables instead of only saying "failed". The note of
the run still prints once: one missing API is not one row.

The CSV export contains the same rows as the result list, UTF-8 with BOM so
that spreadsheet applications show the class names correctly. Its first
columns are the columns of the list, in the same order; after them the file
carries ten facts that the list is too narrow for and that a script would
otherwise have to recompute or look up in the JSON:

| column | why it is in the file |
| --- | --- |
| `RVA` | the vftable relative to the image base: the number a PDB, dumpbin or another disassembler prints. The list cannot give it -- the image base is not a column. |
| `Owner` | the class that owns the vftable. `Type` is the complete object, so the two rows of one class with several vftables look alike without it (`Derived` / `Derived`, owner `Derived` / `Base2`). |
| `Mangled` | the type descriptor's mangled name (`.?AVDerived@@`): what the binary and a PDB use, and not derivable from the demangled name `Type`. |
| `Signature` | the COL's signature field. The dump only prints it when it is not the expected value; a script wants the number either way. Empty for a vftable that only a symbol names (there is no locator). |
| `CD Offset` | the COL's `cdOffset` (hex). The dump only prints it when it is non-zero, for the same reason. Empty without a locator. |
| `Hier. From Types` | the base classes that came from the type information, as the dump prints them (`Dog -> Animal`), when the binary has no readable hierarchy. Empty otherwise, so the column never mixes the two sources. |
| `CHD Problem` | why the binary's class hierarchy descriptor was ignored (`signature 0x1`, `base class array 0x140000000 is not mapped`): the same words the dump prints after `ignored, `. Empty when the descriptor was read. Without the column a rejected hierarchy looks like a class with no base classes (`Entries` is then `0`). |
| `BCA Skipped` | the base class array entries that could not become a base class and why (`1 entry (type descriptor names no class)`, `2 entries (1 invalid pointer, 1 type descriptor names no class)`). `Entries` is what the descriptor *claims*, this is what could not be used; the two together tell a clean array from a damaged one. |
| `Walk Stop Reason` | why the `Walk Stopped At` cell of the row is filled, in the two words of the JSON's `reason`: `no_code` (the slot holds an address IDA has not made code) or `limit` (the walk hit `max_entries`). Empty when the list is complete. The list column is an address in both cases, and a script that reads the file could not tell a cut list from a stopped walk without it. The number behind `limit` is the `Methods` cell (the walk stops exactly at the cap) and `max_entries` in the JSON. |
| `End Check Problem` | where the end-of-vftable check against the structure types raised for this row (`0x1400030e8 (ValueError: ...)`), empty when the end was checked. This is the one way a method list can be too **long**: the walk could not tell where the vftable ends, so it may have run into the next structure. The run-level `structure_check_failed` says only that one row somewhere may be too long; this says which, and where. |

`Abstract` is *not* a column: it is `Pure > 0` (`msvc_rtti.is_abstract`), and
the `Pure` column already says that -- one fact, one cell. Two columns were
appended to the list (both in the table above): `BCA` and `Walk Stopped At`;
after the list the file carries these ten facts. Every column that existed
before keeps its index, so a script that reads the CSV by position keeps
working and only gains fields at the end. (`Walk Stopped At` was first
appended behind the eight in round 45 and moved into the list block in round 46,
before any release: the list is where a reader sees the short `Methods` cell, so
the two numbers belong side by side. Every column that was in the list before
kept its index through both changes.) (Round 45's move involved no
`format_version`: `Walk Stopped At` is a list column, and the JSON keys did not
change. `Walk Stop Reason` is a CSV-only column too, but the summary counters of
round 50 are JSON keys, so `format_version` is 12.) A cell that a spreadsheet would evaluate as a formula is written
with a leading apostrophe, and the export says how many cells it escaped:
a class name comes from the file under analysis, so `=?AV...` in a crafted
binary could otherwise run `=cmd|' /C calc'!A0` when the report is opened.
Quoting is not enough (the quotes are stripped before the value is evaluated),
which is why the apostrophe (the spreadsheet's own "this is text" marker) is
used. A number such as `-1` is data and is left alone, and the JSON export
always keeps the exact name, so a tool that needs the untouched value has it
there. The list and the CSV show the vftable address together with the
symbol IDA has for it (`Symbol`, the same string as the JSON's `symbol`), so a
row can be found in the disassembly by name as well as by address. The text export is the labelled RTTI dump of the Output window plus
the summary.

**Hiding the library classes from the list.** On a Microsoft binary most of the
vftables are library code -- `std::`, MFC, the C++ runtime -- and the class a
person is looking for is somewhere between them. A library class was already
painted in the list (the `LIBLIB` bit of its type descriptor is what
`OnGetLineAttr()` colours), but a colour cannot be sorted, searched or counted.
The right-click menu of the list ends with **PyClassInformer: Hide the library
classes** (round 127): it hides every library row from the window.

- the report file, the JSON/CSV/text export and the Method Classifier tree keep
  every row. The filter is the window's, not the data's -- the chooser keeps
  the rows it was given (`rows`) and derives the rows it shows (`items`), and
  only the second one is filtered;
- the choice belongs to the session: the next list opens with what the last one
  showed, and closing IDA forgets it. There is no `pci_*.json` for it, unlike
  the options (round 124) and the folder of the last export (round 125): those
  are answers about the database, this is a view of a window;
- both directions say what happened, in the Output window:
  `[PyClassInformer] Hiding 12 library classes of 60 rows: the report, the export and the tree keep every row.` and
  `[PyClassInformer] Showing all 60 rows again, the library classes included.`
  A run that found no library class says `Hiding 0 library classes of 40 rows`
  rather than pretending the filter did something;
- with no list open there is nothing to hide. The entry is in the context menu
  of the list only, and a script that calls the handler anyway gets
  `[PyClassInformer] Note: the list is not open, so there is nothing to filter.`;
- the same path from a script: `pci_chooser.filter_action_t().activate(None)`
  toggles the list that is open (that is exactly what the entry does), and
  `pci_chooser.HIDE_LIBRARY["on"]` is the remembered choice.

### Porting the names to another database

Two databases of the same program -- a debug build and a release build, a
patched and an unpatched binary, an older and a newer version -- have the same
classes in them, but usually only one of them has the *names*: a PDB, a mangled
symbol table, or an hour of analysis. The port tool moves what one database
knows into the other. It is a second, independent entry of the plugin: three
entries in the plugin's own **PyClassInformer** menu, under the three *Export
RTTI report ...* ones --
**Save** the names, **Preview** them, and **Import** them back from the JSON
file.

The database being read needs no RTTI at all: a release build with a PDB has no
type descriptors, but the PDB names its vftables -- `??_7Dog@@6B@`, or
`const Dog::vftable` when the database demangles the symbols -- so the parse of
that database lists those classes from the symbols, and the port carries their
method names like any other. (The *receiving* database must have the classes:
its own RTTI is what the match is checked against.)

1. **PyClassInformer: Save the RTTI names for another database...** -- in the
   database that knows the names. It asks for a file and writes the port file
   (a JSON document, `<input file>_pci_port.json` by default): per vftable the
   class, the offset of the vftable in the class, the number of slots, whether
   the class is a library class, the base classes, and the name of every slot.
   If the plugin has not run in this database, it parses it first (and says so).
2. **PyClassInformer: Preview the RTTI names of another database...** -- the
   same match as the entry below, without a question and without a single write:
   the entry to use first on a file that came from somewhere. It ends with
   `Would port the names of ...`, and the database is untouched.
3. **PyClassInformer: Import the RTTI names from a JSON file...** -- in the
   database that has the auto-generated names. It asks for the JSON file (a port
   file *or* a report of this plugin, which is why the entry says "JSON" and not
   "port file"), parses *this* database's own RTTI (the match needs the classes
   of the database being named, never the other one's), prints what it can
   match, and then asks -- the question comes after the plan, because the plan
   is what the answer is about:
   `Apply the names of 3 vftables from test_x64.exe to this database?` No, Esc or a broken file writes nothing. (The id of
   the entry is still `pyclassinformer:port_apply`: only the label changed, in
   round 92, so that it reads as the counterpart of the three exports.)

**Where the entries are, and what to do if one is missing.** Round 116 moved
them out of *Edit/Plugins*, because IDA documents that submenu as one not to be
changed: "You should not change top level menu, or the Edit,Plugins submenus"
(`kernwin.hpp:5739-5741`, the note on `attach_action_to_menu()`). IDA 9.5
accepted every attach into it, answered `True`, and drew three of the seven
entries -- which is that sentence taking effect. All seven are now in a menu
this plugin creates itself, **PyClassInformer** in the menu bar, just *before*
*View*: `menupath="View"` names a menu, and IDA inserts the new one "before it"
(`kernwin.hpp:5699-5701`), the same call the SDK's own `add_menus.py` example
makes. Every entry starts with `PyClassInformer:`, the plugin's own one included
(`PyClassInformer: Yet Another RTTI Parser`). A real IDA 9.5 (9.5.0.261026)
draws it like this, in the order the entries are attached:

```
File  Edit  Jump  Search  [PyClassInformer]  View  Debugger  Extensions  Options  Windows  Help
                            ├ PyClassInformer: Yet Another RTTI Parser
                            ├ PyClassInformer: Save the RTTI names for another database...
                            ├ PyClassInformer: Preview the RTTI names of another database...
                            ├ PyClassInformer: Import the RTTI names from a JSON file...
                            ├ PyClassInformer: Export RTTI report as JSON...
                            ├ PyClassInformer: Export RTTI report as CSV...
                            └ PyClassInformer: Export RTTI report as text...
```

*Edit > Plugins* now holds only IDA's own `PyClassInformer` entry with
`Alt+Shift+L` -- that is the plugin, not the seven. The JSON import is also in
the **right-click menu of the result list** (`[PyClassInformer] N vftables`),
first, above the three export entries -- the window shows the classes, so it is
where a person looks for the way in. That menu ends with one more entry, the
view entry of round 127 (**PyClassInformer: Hide the library classes**): it is
not a menu-bar entry, because there is nothing to hide when no list is open, so
the menu bar keeps the seven and the list has seven too. The hotkey `Alt-Shift-L` and the toolbar
are unchanged. The banner in the Output window says where they are at every load:

```
The JSON entries (import, preview, save) are in the PyClassInformer menu and in the right-click menu of the result list.
```

and says something else when they are not all there -- a copy without its
`pyclassinformer` folder, or an action IDA refused, gets this instead:

```
Only 4 of the 7 entries are in the PyClassInformer menu: the Output window above says what IDA answered, and report_menu_entries() lists them.
```

The sentence is printed after the registrations, so it cannot claim what the
warning above it just denied (round 108), and the number is compared with all
seven: a module that will not import counts as missing rather than invisible.

If an entry is not where you expect it, paste this into IDA's Python console:

```python
import pyclassinformer_plugin as plugin; plugin.report_menu_entries()
```

It prints, in this order: the version and the directory the plugin was loaded
from; **which IDA and which plugin file**, in a line like

```
[PyClassInformer] IDA 9.5.241209, plugin file .../pyclassinformer_plugin.py (2026-11-08 10:22)
```

(an old copy is the first thing to rule out, and the date says whether the file
was replaced); and then one line per entry with what the session recorded --
`in the menu`, `registered, but not in the menu`, or `not registered` (the
Output window said what IDA answered when it was asked, and that is the line to
read). Two notes are appended when IDA and the record disagree:
`(IDA has no action by that name)` -- the name is gone from IDA although this
session registered it -- and `(IDA's label is '...')`, which is what an older
copy of the plugin looks like. Two things that used to take the entries away and no
longer do: a plugin **reload** -- which is what updating the plugin files does --
collected the previous plugin object *after* the new one had registered
everything, and that object's teardown removed the new entries; and an action IDA
refused is now named instead of silently missing (round 103). One more hole is
shut in round 111: a copy written *before* round 103 does not know about the
owner record, so when IDA collects it in the middle of a load it takes out
whatever the new copy had registered so far -- which is how a screenshot showed
three of the seven entries. A load now ends by asking which entries are not
attached, registering them again (three idempotent passes, because the teardown
can land anywhere), and saying so when it could not. The sentence is one of
these two:

`N of the 7 entries had been taken out while this load was running ... they are back now`

`N of the 7 entries had been taken out while this load was running and K of them could not be put back`

and the banner of round 108 then says `Only N of the 7 entries are in the PyClassInformer menu`,
so that no line claims an entry that is not there. If you saw only some
entries after updating, **quit and restart IDA** before anything else -- a
restart has no old object to collect, and all seven come from a single load.

That repair had to learn to *see* before it could repair anything (round 112).
It asked the plugin's own record, and the copy that takes the entries down is
older than the record: it calls `detach_action_from_menu()` and
`unregister_action()` itself, so the record still says "attached" about a name
IDA no longer has -- `missing_entries()` answered `[]` about a menu with three
of seven in it, and nothing was said. The question is now asked of IDA as well
as of the record, with the same pair of answers `report_menu_entries()` prints.
And because nothing says *when* IDA collects the old object, a timer looks
again, once a second for ten seconds, and repairs what it finds -- a sentence
that begins `N of the 7 entries were taken out after this load finished` and
ends `they are back now`. If you saw only some entries after updating and the
Output window says
nothing at all, paste `plugin.report_menu_entries()` -- that report is what
tells a copy that never registered an entry apart from a menu that lost one.

If the entries are missing *now*, in a session that is already running, you do
not have to restart to find out why:

```
import pyclassinformer_plugin as plugin; plugin.repair_menu()
```

That is the same repair the load and the ten-second watch run, on demand, and it
prints which entries were not in the menu, how many came back, and the reason
for each one that did not.

Round 115 added the answer to the state that has no symptom a call can see: a
menu item IDA stopped drawing while the action is still there.  Nothing in the
SDK answers whether an action is *in a menu*, so the menu is written again --
each of the seven detached from its menu and attached again, once per load and
in `repair_menu()` -- and the load says what IDA answered:

```
[PyClassInformer] the 7 entries were detached from the menu and attached again: IDA answered True for every one.
[PyClassInformer] create_menu() answered True
[PyClassInformer] what IDA's menus hold now (read from Qt):
  PyClassInformer: PyClassInformer: Yet Another RTTI Parser | PyClassInformer: Export RTTI report as JSON... | ...
[PyClassInformer] 7 of the 7 labels are in a menu text for text
```

The last three lines are round 117's: the load reads IDA's own menus (Qt) and
prints what they hold, because no action-API call can say whether an item is
*drawn* -- and `attach_action_to_menu()` answering `True` is not that.

Round 128 turned that reading from a *report* into the answer the repair acts
on. The load asks the menus which labels IDA is drawing and writes back only the
entries that are not among them, so a load that finds all seven drawn has
nothing to write again:

```
[PyClassInformer] all 7 labels are in the menu IDA draws: no entry was taken out or put back.
```

and a load that finds one out of the menu names it and writes it again:

```
[PyClassInformer] 1 of the 7 labels were not in the menu IDA draws (pyclassinformer:export_json); each was detached from the menu and attached again: IDA answered True for every one.
```

(The six module entries are still taken back and registered again when a load
finds their names already taken: that is the round-104/105 take-back, which is
what makes an update replace the handler of the old copy. It is registration,
not this pass, and this round does not touch it.)

That is the state that had no name before: an action IDA still has whose menu
item is gone -- registered, and "attached" to both questions the action API can
answer, and drawn nowhere. `missing_entries()` could not see it, so nothing
would ever have put it back; now the menus are asked, and `repair_menu()` says
the same line. Two states are still written blind, and each says which it is: a
session without Qt (idalib, text mode) cannot read a menu and keeps the
round-115 pass over all seven; and an IDA with no menu of this plugin at all
gets `create_menu()` and the seven attaches, because the menu is what is
missing there, not the entries.

Round 129 closed the last way the record could lie about itself. `_OWNER` is
`False` while a load is in progress, and every reader treats that value as hands
off: the teardown of an older load returns without taking anything down, and the
watch forgets itself. A load that raised anywhere after claiming the entries
left that `False` behind for the rest of the session, so an *unload* afterwards
kept the entries in the menu for good. The rest of `init()` is one call now,
whose failure is repaired and re-raised:

```
[PyClassInformer] the load did not finish (RuntimeError: no room for the menu): no load owns the entries now, so a teardown and repair_menu() still work.
```

The record goes back to `None` (the state a session has after an unload), a
watch this load had already started is stopped, the plugin object stays on
`ida_kernwin` so `repair_menu()` can still repair the menu with it, and the
entries the failed load registered stay -- they have the names the next load
registers, and taking them down in a failure path could take down a session that
is still using them. IDA's own report, the traceback, follows the line.

Round 130 turned the last line of `sdk_check.py` that asked no question into a
question. `calls` compared 93 of the 317 call sites with a Python signature and
*listed* the other 130, because the Python layer of 9.5 does not spell out
`create_menu()`, `set_cmt()` or `get_segment_info()` -- the header does, so those
call sites are now read against the prototype (parameter count, required count,
`...`), with one rule: the buffer the binding returns (a leading `qstring *`, or a
`char *buf, size_t bufsize` pair) is not a parameter. Without the rule the
comparison refused 13 calls, and every one of them was such a name.

The cross-check travels with it and is blunt: the prototype and the Python layer
agree on the shape of just 31 of the 75 names both describe, because SWIG does
more than drop a buffer (`msg(const char *, ...)` is `msg(text)`, `get_bytes()`
keeps its buffer, `ask_str()` writes through one). So the 130 comparisons answer
"too many arguments or too few", not "is this call right" -- and the documentation
says both halves.

The round also added the reader of the documentation's own structure. Three rounds
in a row inserted an item with a script anchored on a phrase of the previous item,
and twice that phrase sat near the end of it: the item was cut in two, its tail
left after the new one, and every number the script prints stayed the same. The
items are now checked to be numbered once, without a gap, with no two lines of one
item copied into another.

Round 131 moved the library flag out of the loop that writes names. A port file
says whether a class is library code; the flag was written per slot *inside* the
naming loop, so a slot the file has no name for -- unnamed, pure, or a name the
tool refused -- stayed user code, while a parse marks every slot of a library
class (`rename_func()` writes the flag before it looks at the name). The flag is a
pass of its own now, and a dry run counts it too: its summary says
`4 renamed, 2 marked library` where it used to stop at `4 renamed`.

Round 133 asked the question that count skipped: *which* name the run would
leave, and *how many* functions there are. A function deleted and made again keeps
its name, an analyst may have named an address before its function existed, and
two slots can hold one function (ICF, two names for one method) -- so the run
counts `same`, `kept` and one `function added` where the preview counted renames.
The preview now carries the run's own memory of what it would have written, and
one function is one flag. The same over-count was there for plain renames since
the preview entry, and is fixed with it.

Round 132 found the last write that a preview made. `apply_plan()` says a dry run
"counts what it *would* do and writes nothing", and four of its five writes kept
that: a rename, a comment, a hierarchy comment and the library flag. The fifth,
`add_func()` for a slot that holds no function, ran before `dry_run` was looked
at -- so a preview with that option on created the function, and printed "Would
port the names ...". It makes nothing now, counts the function it would make
(`4 renamed, 1 function added`), and a run that makes one says so too.

When one of the fourteen answers is `False`, the line names the entry with both
answers (`pyclassinformer:port_save (detach True, attach False)`), because which
of the two calls a real IDA refuses is the one thing nobody has measured yet. The load itself now says which copy it is
(`[PyClassInformer] version 1.1, <file> (<date>), IDA <kernel>`), and a banner
that cannot claim all seven names the entries that are missing instead of only
counting them.

Round 113 made that repair cost what it says it costs. Its three passes used to
run whether or not the first one had worked, and each pass registered *every*
entry: on one lost *export* entry, 38 `detach_action_from_menu()` calls -- the whole
menu, three times, taken down and put back, a second after the load, possibly
while you are looking at it. Now a pass that does not help ends the repair, and
only the entries that are gone are registered: one lost entry is one
registration, no entry that is already in the menu is touched, and a clean load
does nothing at all.

**The round trip, on one page.** A report is enough to carry the names, and the
two menus are all of it:

| Where | What to click | What you see |
| --- | --- | --- |
| the database that has the names | *Export RTTI report as JSON...* | `Report exported to ...test_x64_pci.json` |
| the database that has `sub_` names | *Import the RTTI names from a JSON file...* | the dialog already offers `test_x64_pci.json`; the plan, then the question |
| ... and answer Yes | | `Ported the names of 2 vftables: 4 renamed.` |

The whole Output window of such a run, off an exported report:

```
[PyClassInformer] Report exported to C:/samples/test_x64_pci.json
[PyClassInformer] test_x64_pci.json is a report of this plugin, not a port file: its names are used.  What a report does not carry is a comment of the analyst's; its method lists are whole only when neither the walk nor the end check stopped, which is the rule the port file's lists follow too.
[PyClassInformer] Port file of test_x64.exe (x64, 2 vftables), written by PyClassInformer 1.1 on 2026-11-08T09:12:44Z, converted from a report.
[PyClassInformer] Port plan: 2 vftables can take names (2 by class name).
[PyClassInformer] Ported the names of 2 vftables: 4 renamed.
```

Both reading entries take a **port file or a report**, and the file dialog offers
the name of the JSON file used last -- the report just exported, the port file
just saved, or the file the preview just read, one after the other; a first run
offers `<input file>_pci_port.json`. Both dialogs are titled and
filter the list to `*.json`: the third argument of `ask_file()` is the dialog's
*title*, with a `FILTER ` description in front of a newline
(apidoc/ida_kernwin.py:236), so a bare mask there is a dialog *called* `*.json`
with no filter at all, which is what the plugin passed until round 79.

**A report is a source too.** The database that had the names may be gone, and
the JSON report it exported (*Export RTTI report as JSON...*, `*_pci.json`) is
then the only file there is -- but its per-slot names are the same names, so
pointing either reading entry at a report works, and says what it is first:

```
[PyClassInformer] report.json is a report of this plugin, not a port file: its names are used.  What a report does not carry is a comment of the analyst's; its method lists are whole only when neither the walk nor the end check stopped, which is the rule the port file's lists follow too.
[PyClassInformer] Port file of test_x64.exe (x64, 2 vftables), written by PyClassInformer 1.1 on 2026-11-08T09:12:44Z, converted from a report.
```

What a report does not carry is why it is not simply a port file: the analyst's
comments (a report never had them) are the one thing that does not travel. A row
counts as complete only when neither the walk nor the end check stopped (the
tail of a list whose end check raised may belong to the next structure), and the
saved port file counts it the same way -- it names the slot in
`end_check_failed_at` (round 272: the saved file used to say `complete` about
lists whose check had raised, and the plan of one database then named two
vftables from one file and none from the other). The match, the plan and the
counters are the ones of a port file that has the same names -- the same
database, read both ways, gives the same plan. That includes
the class hierarchy: a report files the paths of *every* vftable of a class
(`all_hierarchy_paths`), and the conversion reads those. The per-vftable
`hierarchy` names only the chain of one subobject, and a class with two vftables
used to lose the base classes the other one brought -- `Derived` at offset 0 said
`Derived, Base1` where the port file said `Derived, Base1, Base2`. The same
divergence had a louder face: since the file then disagreed with the database,
every vftable of the class came back as *another hierarchy*, so a report of one
database warned about two hierarchies it did not have. Both files now plan,
count and warn the same, and a report whose hierarchy cannot be read (a key that
is not a list, a record without a path, a list of names where a list of paths
belongs) is still converted -- the names are what you came for -- with one line
saying which vftable it was and what may be missing.

Both of the last two start with what the file says about itself, so the answer
can be read before the question:

```
[PyClassInformer] Port file of test_x64.exe (x64, 2 vftables), written by PyClassInformer 1.1 on 2026-11-08T09:12:44Z.
[PyClassInformer] Port plan: 2 vftables can take names (2 by class name).
```

**A file this plugin did not write** is read field by field, and a field whose
type is wrong is refused before anything is written: `"library": "no"` is a
*string* (and a string is true, so it would have marked every matched function as
library code), `"bases": [1]` is not a list of class names, and
`"complete": "yes"` is not a flag. The *bytes* are read too: a byte order mark --
what a Windows editor adds to UTF-8, and what UTF-16 always has -- says how to
decode the file; a markless file that decodes to NUL bytes is named as the UTF-16
or UTF-32 it is instead of being parsed into nonsense; and a key that appears
twice is refused by name, because `json`, left alone, keeps the last value and
says nothing, and choosing between two `bases` lists is not a reader's business.
A report that converts to such a file is refused with the same sentence, and a
truncated, empty or binary file is a sentence too -- the menu action never ends
in a traceback.

**A key this version does not read** is a field you thought travelled, and it is
no longer ignored in silence: the format is open in both directions (a field a
later version adds is ignored, not refused, so an addition does not make every
older copy refuse the file), but one line per place says which keys were not read
and which ones that object carries:

```
[PyClassInformer] Warning: slot 0 of vftable entry 0 has a key this version does not read ('siganature'), so it is not applied; a slot carries name, method, signature, comment, repeatable and pure.
```

That matters for `signature` more than for anything else: it is the one thing
that keeps a name off a slot this build gave to another method (a re-ordered
overload, a method moved to a base class), so a misspelled `signature` used to be
a safety check that was silently off. A vftable names its own keys in the same
way, and so does the file as a whole; the document is still applied, because an
extra key is not damage and the names are what you came for.

A port file from **another architecture** is not refused (the class name and the
slot count are still all the match needs), but it is said out loud before the
plan: two databases of one build always have one architecture, so an x64 file
applied in an x86 database is a match of two different builds, and the user has
to know that before the names go anywhere.

**How a vftable is matched**
A name may only be written where the slot means the same thing in both
databases, so a match needs facts about the binary, not a guess about it:

- the **class and the number of slots** are the same. The class is the same
  when its **name** is the same, or when the **mangled name of the type
  descriptor** is (`.?AVDog@@`): two databases of one binary store the same
  mangled name, while the demangled one depends on the demangler that wrote it
  into the database (`Dog` in one, `class Dog` in the other), and the mangled
  name is what is used then -- the names are still written under this
  database's spelling of the class; or
- the class of this database is **not in the port file at all**, but one of its
  **base classes** is, that base class has the **same number of slots**, and the
  hierarchy of the port file is covered by the hierarchy of this database. This
  is the sub-class only the newer build has, derived from a class both databases
  know: its vftable starts with the base class's methods, so the method names of
  the base class are its method names (the class name in front of them is the
  name of *this* database's class: `Puppy::speak`, not `Dog::speak`);
- the **offset of the vftable in the class** agrees when a class has several
  vftables (multiple inheritance): that is what tells the primary vftable of a
  class from the one of a base subobject;
- the **nearest ancestor wins**: a class and its parent may have the same number
  of slots, and the parent's method names would then name the wrong class, so
  the first base class of this database's hierarchy (or the class that owns the
  vftable, for a subobject) is the one that is used -- a further ancestor is not
  tried when the nearer one is in the port file but cannot be used.

Nothing is matched on a *similar* name (there is no fuzzy match): a class whose
name is another string and whose mangled name differs too, or that has a
different number of slots, or whose method list is **not complete**
(the walk hit a slot IDA has not made code, or the 8192-slot limit) is left
alone, and the output names every one of them with the reason:

```
[PyClassInformer] Port plan: 3 vftables can take names (2 by class name, 1 through a base class); 1 cannot.
[PyClassInformer]          Puppy (0x1400031b0): no base class has 3 slots in the port file (Dog has 2)
```

A wrong name is worse than no name: a slot count that is short because the walk
stopped is not the count of the class, and a list that is short in the port file
must not match a shorter vftable here. Both are refused, with the address where
the walk stopped.

**What is applied**
- the **function names** of the matched vftables. A name IDA did not generate --
  an analyst's name, a symbol -- is *not* replaced (the run counts it as "kept
  their name"); `force` exists for a script, and the menu entry does not use it.
  A name this tool wrote is not touched again, so a second run writes nothing.
- a name this database **already holds at another address** is a failure of that
  slot (the counter says `1 failed` and the warning names the address), never a
  variation of it: IDA's `SN_FORCE` flag would store `Dog::speak_1`
  (`name.hpp`, line 81), and a name nobody asked for is worse than no name. The name is
  read back after the write, so the counter is about what the database holds.
- the names are carried **as the string this database holds**, whichever way it
  got it: a name a person typed, a name from a PDB (mangled `?speak@Dog@@UEAAXXZ`
  or demangled `Dog::speak`), a name from a map file. The tool does not tell
  them apart and does not prefer one: it moves the name. A **mangled** name is
  the better of the two to carry, because it *is* the signature -- two methods of
  one class with the same parameters differ in the mangled string, and IDA shows
  the demangled form of exactly that string. When a slot is matched through a
  base class and the name is mangled, the class component of the mangling is
  rewritten, so the signature survives: `?speak@Dog@@UEAAXXZ` becomes
  `?speak@Puppy@@UEAAXXZ` (a demangled name can only be recomposed as
  `Puppy::speak`). What cannot become a name of this class is refused: a
  constructor or destructor, an operator, a lambda invoker (`<lambda_1>`), a
  class that is no name at all (`<lambda>` has no head, `Vector<>` names no
  argument), and anything else this tool would have to let IDA store with `_` in
  place of a character it does not accept.  A **template** class is not refused
  that way: the classifier writes `Box<int>::get` itself (`Box<int>` and
  `std::vector<int>` are whole names -- a template of names, nested or not), so
  a port file can say the same name back.  A *mangled* name cannot carry one --
  the mangling of `Vector<int>` is `?$vector@H` -- so a slot rewritten as a
  mangling is refused when its class has an argument, and only there.
  Which class a name belongs to is read at the last `::` **outside** its angle
  brackets: `Box<std::pair<int,int>>::Box<std::pair<int,int>>(void)` is the
  constructor of `Box<std::pair<int,int>>`, not a method called `pair<int,int>>`
  of a class called `Box<std::pair<int,int>>::Box<std` -- so the port file's
  `method` field carries the method's name, and the counter says "constructor of
  another class" rather than "could not be named here".
  A name like that is **counted, not dropped silently**, and the counter keeps
  the two cases apart: `had no name in the port file` is a slot the source
  database had no name for, `could not be named here` is a name the file has and
  this tool may not write (the function keeps its name here).  A counter is
  written with the number it counts, and in the singular when that number is
  one: `1 pure slot`, `2 pure slots`, `1 constructor of another class`.
  Before a name is written, the database is asked: `ida_name.is_ident()` knows
  the characters `ida.cfg` accepts, and a name that would come back with `_` in
  it (a demangled prototype, an operator, a name with a space) is **not
  written** -- the function keeps its name, the run counts it as
  `could not be named here`, and the first one is named in a warning with its
  address.
  `ida_name.set_name()` also refuses a name **another item already holds**
  (its return value is 0 unless `SN_FORCE` is asked for, and that flag answers
  with a variation of the name nobody asked for, so this tool never passes it),
  and that is a question the tool can ask itself: `ida_name.get_name_ea()`
  says whose the name is. So a name the port file gives to two slots -- a
  hand-edited file, two methods one demangler reads alike -- or one this
  database already has at another address is **counted as**
  `had a name another item holds`, and said once with both addresses, instead
  of being handed to a `set_name()` that answers 0. The preview and the run
  count the same thing, which is what makes the dry run a preview: it has
  written nothing, so it remembers the names it would have written, and a name
  an earlier slot has *freed* is one a later slot takes (round 269).
- **`FUNC_LIB`** on those functions when the class is a library class in the
  port file: the answer came from the class name, so it is the same fact in both
  databases (the same flag the *Virtual method classification* sets, and the same
  `ida_funcs.set_func_flags()` a real IDA 9.5 documents). A database that refuses
  the flag is counted (`refused by IDA`) and said once, not silently skipped.
- the **class hierarchy**, as a *repeatable* comment on the vftable, and only for
  a class whose own hierarchy this database could not read (a vftable that only a
  symbol names, a damaged class hierarchy descriptor, and no PDB type to fill
  the gap). It never replaces a comment -- the plugin's own comment of the
  address is the non-repeatable one, which is a separate storage in IDA -- and it
  says where it came from: `[PyClassInformer] hierarchy from test_x64.exe: Animal`.
- the **comments the analyst wrote**: the item comment of a vftable, and the
  function comments (plain and repeatable) of every matched method. Only the
  comments of a *person* travel: the annotations this plugin writes describe the
  RTTI of the database they were written in, and the database that reads the port
  file has its own RTTI to describe, so they are left behind. The text is written
  as it is -- without the `[PyClassInformer]` prefix -- because a prefixed
  comment is one the annotation feature replaces on its next run, which would
  undo the port. The rules are the ones of a name: an empty place is filled, the
  same text is counted as "already there", a comment *of this database's
  analyst* stays (the run says how many), and the space taken by an annotation
  of this plugin is used (it is a description of this database, and the
  annotation feature writes it again). A comment travels only with a **class**
  match: for a match through a base class the slot means the same method, but
  the comment was written about the base class, and putting it under the
  sub-class would say something nobody said.

If the same class name has a different hierarchy on the two sides
(`Dog: Animal` here, `Dog: Object` in the port file), the names are applied
anyway and the difference is printed: the class name and the slot count agree,
but two classes with one name are not impossible, and the user has to know. At
most five such warnings are printed, then a count.

**A call that raises is a counter, not a traceback.** Writing the names asks
the database several questions per slot -- is there a function here
(`get_func_start()`), make one (`add_func()`), write this name (`set_name()`),
read back what it holds now (`get_name()`), read and set the flags of the
function (`get_func_flags()`, `set_func_flags()`). Each of them documents a
*return value*, and each of them can also raise; a raise in the middle of a run
of two hundred slots would end the menu action in a traceback and leave the
database named halfway with no summary at all. So a raise is counted with the
names it could not write, under a word of its own -- `4 raised an exception`,
never `refused by IDA`, because a call that threw did not answer anything --
printed once with the call, its message and the address
(`IDA raised RuntimeError: ... while naming the function at 0x...`), and the
run goes on: the remaining slots are still named and the summary still prints. A name that was written but cannot be read back is not counted as
renamed either -- the read-back is the fact the counter is about -- and a
comment whose question raises says so instead of disappearing (the comment
paths already worked that way).

The same rule holds in the *other direction*, and the *Save* entry learned it
in round 99: the comment of a slot is read with `get_func_start()` and
`get_func_cmt_ea()`, and either can raise, so a comment that cannot be read
does not travel -- the file is written without it and the run ends with
`Warning: N comments dropped from the file`, instead of the whole entry ending
in a traceback. (The file it writes is the very document it printed the line
about: the save collects it once and hands it to the writer, so a warning
cannot name a different set of slots than the file has.) That is also true of the two questions *both* entries ask the
kernel before anything else: `ida_name.is_ident()` (the name check, which falls
back to writing the name as it is -- `SN_NOCHECK` is still not passed, so IDA
refuses a name it will not keep, and that refusal is counted) and `ask_file()`
(the dialog, which says that it could not be opened and that nothing was done).
A test walks every public callable of every SDK module the offline harness
provides, makes it raise, and runs all three entries, so a new call on one of
these paths has to answer for itself.

**What is *not* applied**
Prototypes, structure types and variable names, and the annotations of this
plugin (they are regenerated by parsing). A name is a fact this database
can check (the slot points at a function); a prototype is a claim about the ABI
that has to be trusted, and a wrong prototype silently changes how the
decompiler reads the function (argument spacing, the return value, the
pseudocode). The port file does not carry them, so a later version cannot apply
them by accident either.

**The port file**
```json
{
  "format": "pyclassinformer-port",
  "format_version": 1,
  "generated": "2026-11-08T09:12:44Z",
  "plugin_version": "1.1",
  "input_file": "C:/samples/test_x64.exe",
  "imagebase": 5368709120,
  "architecture": "x64",
  "vftables": [
    {"vftable": 5368721816, "class": "Dog", "offset": 0, "slots": 2,
     "complete": true, "walk_stopped_at": null,
     "end_check_failed_at": null, "library": false,
     "mangled": ".?AVDog@@",
     "bases": ["Dog", "Animal"],
     "comment": "the callback table",
     "methods": [{"name": "Dog::speak", "method": "speak",
                  "signature": "", "pure": false,
                  "comment": "loads the config", "repeatable": ""},
                 {"name": "Dog::fetch", "method": "fetch",
                  "signature": "", "pure": false,
                  "comment": "", "repeatable": ""}]}
  ]
}
```

`complete` is the *whole* list: a slot count that is short because the walk
stopped, or because the end check raised, is not the count of the class, and a
port file that says `false` is never used for a match (the side that reads it
says so, in the words of the reason it is false). The two reasons are two keys,
because they are not the same news: `walk_stopped_at` is the slot the walk
stopped at (IDA has not made code there), and `end_check_failed_at` the slot the
end check raised at (the slots after it may belong to the next structure); a list
that is whole carries `null` in both. The same two keys are written into a
document converted from a JSON report, and the file that was *saved* names them
as well (round 272: it named only the first, so a run whose end check raised
saved a document that promised lists nobody had checked, and the plan used
them). `class` is the class name as this database spells it (the demangled type
descriptor), `mangled` the name of
the type descriptor itself: the second one is the identity of the class across
databases, the first one is the name a reader shows. `comment` is the item
comment of the analyst's on the vftable, and the `comment`/`repeatable` pair of
a method the two function comments of the analyst's (the empty string when
there is nothing to carry, and never a comment of this plugin's). `signature` is
the part of a mangled name that makes it *that* method (`?speak@Dog@@UEAAXXZ` has
`@UEAAXXZ`), empty when the name is not mangled: a vftable slot is a position,
and two builds of one class can hold different methods at the same position, so
the tool compares the two signatures before it counts a slot as "the name stayed
because yours is better" (round 121). The same key is written into a document
converted from a JSON report (round 122): the signature is read off the name,
so both ways of making a file answer the question, and a value that is not text
is refused by name like every other field. The `format` marker is the
point of the first two keys: a report of this plugin (`format_version` 13) or
another tool's JSON is refused with a sentence that says what is wrong, because
applying names out of the wrong file is worse than doing nothing. A file from a
newer version of the tool is refused too.

The tool's own names in front of the class are the ones the *Virtual method
classification* writes (`Class::Method`); IDA validates a name while storing it
(`SN_NOCHECK` replaces a character it does not accept), so the exact characters
of a composed name depend on the database's name characters. A mangled name from
a same-class match is kept exactly as the port file has it.


## IDA 9.5 compatibility notes
IDA 9.5 (build 9.5.261026) changed several things that affect this plugin. All
of them are handled, and the handling is version agnostic (older IDA versions
keep working the same way):

- **Qt 6.12 LTS / PySide6 upgrade.** The optional Qt helpers (`qtutils.py`)
  no longer assume a specific binding or a specific `Qt` enum layout: the binding
  is chosen by the IDA version (PySide6 from 9.2 on, PyQt5 before, the other one
  as a fallback), and the `Qt` enum is looked up in `QtCore.Qt.ToolBarArea`
  first. When no binding is available (e.g. idat, IDA free, idalib) the plugin
  still loads and only the toolbar icon hook is skipped: every helper returns a
  neutral value instead of raising (`None`, `False`, `(0, 0)`, `-1`), which is
  what a text-mode session depends on. The dark/light detection reads the
  channels of a Qt `QRgb` in the Qt order (`0xAARRGGBB`, alpha dropped) and grabs
  a single pixel.
- **`ida_struct`/`ida_enum` are gone** (removed in 9.0). Structures are created
  with a layout computed in Python (`ida_compat.compute_layout`), so RTTI is
  parsed even if the database refuses the type. The backend follows the
  official guidance (`IDAPython porting guide for IDA 9`): the `idc` wrappers
  (`add_struc`/`add_struc_member`) up to IDA 8.4, and
  `tinfo_t.create_udt()`/`tinfo_t.add_udm()` from IDA 9.0 on. Set
  `ida_compat.PREFER_LEGACY_STRUCT_API` to `True`/`False` to force one of them.
  `tinfo_t.set_named_type()` may return a `terr_t` (where `TERR_OK == 0`), which
  is handled by `ida_compat.terr_ok()`.
- **`XrefsTo()` reports Thumb/MIPS16 function pointers as `address + 1`** on
  ARM since 9.5. The plugin passes `ida_xref.XREF_EXACT` when available, so a
  vftable is not reported twice and constructors are not missed; 32 bit ARM
  pointers are also normalized by clearing the Thumb bit.
- **Chooser constants moved** (`ida_kernwin.CHCOL_*` vs `Choose.CHCOL_*`).
  `chcol()` resolves them on both locations and falls back gracefully.
- **Quick filter rework / Shift+Enter.** Nothing to do, but note that the
  earlier note about the quick filter still applies to the Method Classifier.

### Correctness notes
The vftable handling was tightened in several places. These are the two
behaviors that differ from older releases of this plugin:

1. Compiler generated code usually references the **slot that holds the RTTI
   pointer**, i.e. `vftable - pointer_size`, not the first method slot. Both
   addresses are now checked, so constructors/destructors are found in binaries
   where they used to be missed. The slot itself is named `vtable__<Class>`.
2. The vftable length is computed by walking the slots until a slot no longer
   points to code (this is deterministic). The previous implementation asked
   IDA for the next slot with an xref, which returned a single method per
   vftable in databases where the method slots had no xrefs.

### Review against the official documentation
The changes above were checked against Hex-Rays' documentation for 9.5:

- [IDA 9.5 release notes](https://docs.hex-rays.com/release-notes/9_5): Qt 6.12
  / PySide6, `XREF_EXACT` and the Thumb/MIPS16 xrefs, the installation
  manifests, the removed `ida_struct`/`ida_enum`, the new class API (Dalvik is
  its first backend, so it does not replace an MSVC RTTI parser), the new
  `export_listing` API, the reworked quick filter (see the tip above), the
  `ask_file("","")` crash fix (the plugin always passes a `defval` and a title
  with a `FILTER ` description, which is what the third argument is:
  apidoc/ida_kernwin.py:236),
  "filtering and selecting in large folder trees is much faster" (what the
  Method Classifier does), and the plugin directory ordering fix. The 9.5 notes
  do **not** announce a `Choose` callback change.
- [IDAPython porting guide for IDA 9](https://docs.hex-rays.com/developer/idapython/how-tos/idapython-porting-guide-ida-9):
  `add_struc` -> `tinfo_t.create_udt`, `add_struc_member` -> `tinfo_t.add_udm`,
  `get_struc_id` -> `get_named_type_tid`, `del_struc` -> `del_named_type`, and
  `struc_t`/`member_t` -> `tinfo_t`/`udm_t`. This is what `ida_compat.py` uses.
- [IDAPython API reference](https://python.docs.hex-rays.com/):
  `ida_typeinf.apply_tinfo(ea, tif, flags)`, `udm_t.offset`/`size` in *bits*,
  `Choose.OnGetLineAttr(n)` (still there in 9.5, returns `(color, flags)`),
  `CH_TM_FULL_TREE`, `ida_dirtree.get_std_dirtree()`, `ida_xref.XREF_DATA`.
  The plugin only uses APIs that are documented for 9.5; the legacy `idc`
  structure calls (`add_struc`, `add_struc_member`) exist only as a fallback
  for IDA <= 8.4 and are guarded with `hasattr()`.
- [tinfo_t reference](https://python.docs.hex-rays.com/classida__typeinf_1_1tinfo__t.html)
  for the annotations: `set_type_cmt(cmt, is_regcmt=False, etf_flags=0)`,
  `get_type_cmt()`, `set_named_type(til, name, ntf_flags)` - all three return a
  `tinfo_code_t`/`terr_t`, where **zero means success**, so the results are
  passed through `ida_compat.terr_ok()` and never used as booleans.
  `set_type_cmt()` is documented as working "only for non-trivial types", which
  is why it is applied to the five RTTI structures and to nothing else.

The IDAPython wrapper itself was read as well ([HexRaysSA/idapython](https://github.com/HexRaysSA/idapython),
`pywraps/py_kernwin_choose.py`, `pywraps/py_kernwin_askform.py`,
`pywraps/py_kernwin.py`, `examples/widgets/tabular_views/custom/chooser_with_folders.py`),
because two things cannot be seen in the API reference alone:

- `py_kernwin_choose.hpp` wires `OnGetDirTree`/`OnIndexToInode` to
  **`CH_HAS_DIRTREE`** (`{ S_ON_GET_DIRTREE, CFEAT_GETDIRTREE, CH_HAS_DIRTREE, 0 }`),
  and the official `chooser_with_folders.py` example passes that flag. The
  Method Classifier used to pass the legacy `CH_TM_FULL_TREE` bit only, which the
  Python wrapper does not consult, so the tree could silently show up as a flat
  list on new IDA versions. Both bits are now passed (`mc_tree.TREE_FLAGS`,
  resolved with `_kernwin_flag()`, which also accepts the `OBSOLETE_*` spelling).
- the same example returns `(self.dirspec, self.dirtree)` from `OnGetDirTree()` -
  the tuple keeps the `dirspec_t` alive - which is exactly what the plugin does.

It also confirmed `Choose.__init__(title, cols, flags, popup_names, icon, ...)`,
`OnGetLineAttr(n) -> (color, flags)`, `OnSelectLine(sel) -> (changed, selection)`,
`load_custom_icon(file_name=None, data=None, format=None)` and the `Form` control
API (`FormChangeCb`, `RadGroupControl`, `ChkGroupControl`, `EnableField`,
`SetControlValue`, `Compile`, `Execute`, `Free`). `update_action_icon(name, icon)`
takes the **action name**, not the menu path - the plugin passed the path, so
the icon of the menu entry could never be set; it now passes the action name.

The APIs the plugin calls were re-checked one by one for the final review:

| Module | Used for | Verified |
|---|---|---|
| `ida_bytes` | RTTI bytes, vftable slots, comments | `set_cmt(ea, cmt, rptble) -> bool`, `get_cmt(ea, rptble) -> Union[str, None]` (the code turns `None` into `""`), `del_items(ea, DELIT_SIMPLE, size)`, `create_struct(ea, **length**, tid, force=False)` - the argument order was checked against the reference, because passing the size where the type id belongs would silently destroy the structure |
| `ida_funcs` | function comments, `FUNC_LIB` | `get_func_cmt(func, rptble)`/`set_func_cmt(func, cmt, rptble)`, `get_func`, `update_func`, `FUNC_LUMINA`/`FUNC_THUNK` |
| `ida_typeinf` | RTTI structures, type comments | `create_udt`/`add_udm`/`set_named_type`/`set_type_cmt` return `tinfo_code_t`, `apply_tinfo`, `udm_t.offset`/`size` in bits, `get_named_type_tid` |
| `ida_kernwin` | chooser, form, actions, docking | `Choose` (`CH_*`, `CHCOL_*` via `chcol()`), `OnGetLineAttr(n) -> (color, flags)`, `get_chooser_rows(cri, chooser, GCRF_*)`, `set_dock_pos(title, dest, orient)` (`DP_FLOATING`, then `DP_TAB` next to "Functions"; the two calls are guarded separately), `ask_file`, `UI_Hooks` |
| `ida_dirtree` | class folders, moving functions | `dirtree_t.rename()` moves an entry into a directory (`DTE_OWN_CHILD`/`DTE_BAD_PATH` error codes), `mkdir()` wants a trailing `/` and is asked for every level of a path (`dirtree_utils.ensure_dir()`, so the plugin never depends on whether IDA creates the parents), `rename()` reports its result as a bool on some versions and as a code on others, so a move is confirmed by asking the tree where the entry is afterwards, `dirtree_iterator_t.cursor`/`.pattern`, `get_std_dirtree(DIRTREE_FUNCS/NAMES)` |
| `ida_ida`/`ida_idp`/`ida_nalt`/`ida_segment`/`ida_xref`/`ida_name`/`ida_auto`/`ida_loader`/`idc`/`idautils` | architecture, segments, xrefs, names, auto analysis | `inf_get_procname()`, `get_segm_class(s) -> str \| None`, `ph.id`, `XREF_DATA`/`XREF_EXACT`, `demangle_name`, `SN_NOCHECK`/`SN_FORCE`, `REF_OFF32`/`REF_OFF64`, `get_strlit_contents()` (returns `bytes`, so only that one is decoded) |

IDA 9.0 made the string getters (`get_segm_class()`, `inf_get_procname()`,
names, paths) return `str`. The code compares them through
`ida_compat.as_text()`, so a `bytes` value - an older IDA, or a processor module
that was not updated - can never silently turn into "no `.rdata` section found"
or "unknown architecture".

The fallbacks themselves are tested by *removing* the newer API from the mock and
watching the older one answer (`tests/test_ida_compat.py`): no
`IDA_SDK_VERSION` (the kernel string decides), no `XREF_EXACT` (0), a
`set_named_type()`/`set_udm_type()` that takes fewer arguments (the call is
retried without them), no `get_named_type()` (the tid lookup is the second
chance), a `get_named_type_tid()` that is not there (the `idc` wrapper, then the
type itself), an `ida_bytes.create_struct()` that refuses (the type API is used
directly), and neither structure backend at all (the offsets come from the spec,
so parsing still works and the plugin says so).

`tests/test_apidocs.py` keeps this honest: it walks the syntax tree of every
plugin module and fails if an `ida_xxx.name` reference does not exist in the
9.5 model (strings and comments are ignored, so a typo in an API name is
caught). It also fails if a module that IDA 9.0 removed (`ida_struct`,
`ida_enum`) is imported outside a `try` block, and if a `CHCOL_*` value is
hard-coded instead of resolved with `chcol()`.

Four regressions were found this way and fixed: a `del_items()` call that used
`DELIT_DELNAMES` (it deleted IDA's own `??_R0?AVFoo@@` type-descriptor names),
a `set_named_type()` return value that was read as a boolean although it is a
`tinfo_code_t` (this made the plugin silently fall back to the legacy structure
backend), the same mistake in the other direction - `if not tif.set_type_cmt(...)`
treats the success of `set_type_cmt()` (`TERR_OK`, i.e.
`0`) as a failure - and a stale-state bug found by the new dirtree model: the
Functions/Names trees are per database, so the harness has to drop them between
two databases (the plugin itself was fine). All of it is covered by tests now.

## Testing without IDA, and what only IDA can prove
The repository ships an offline test harness. It contains a small model of the
IDAPython 9.5 API (`tests/mock_ida`) and a builder for synthetic MSVC RTTI
images (`tests/fakepe.py`), so the parser, the report writers and the UI
classes can be exercised on any machine:

```bash
python3 tests/run_tests.py        # the whole suite, no IDA required
python3 tests/run_tests.py -v
python3 tests/run_tests.py --shuffle   # the same tests, in another order
```

GitHub runs it for you (round 187): `.github/workflows/tests.yml` runs the suite
on every push and pull request -- once as it is, once with an unclosed file
turned into an error, and once in another order (`--shuffle`, round 188: the
file order had hidden four tests that only passed because of what the test
before them left behind) -- and then the ten gates below that need no SDK, one
step each (round 268: it was four, and the list of the job's steps and
`tests/test_workflows.py`'s copy of it are compared in both directions now, so a
step deleted from the file fails the suite).  The SDK comparison is a job of its own (`.github/workflows/sdk.yml`),
because it needs a checkout of the 300 MB SDK: that job fetches the pinned commit
the API document names and runs the whole comparison, so the numbers below are
read on every push instead of by a hand that may not make the run (round 229
found them two call sites stale).  The commands stay runnable by hand, which is
what the panel below is for.

The other half of the check needs the SDK itself, and is a separate script (it
is not part of the suite, because the SDK is not vendored here):

There is a second script for the *words* instead of the calls:
`python3 tools/sentences.py` walks every sentence the plugin prints and says whether a test reads it -- as a unit test does, so `--check` fails when a sentence becomes unquoted and nothing explains it (item 69 of the same document).

```bash
git clone https://github.com/HexRaysSA/ida-sdk /tmp/ida-sdk      # commit 04c0a98
python3 tools/sdk_check.py --sdk /tmp/ida-sdk/src                # all twelve checks, and counts
# the same thing the `sdk` job runs: exactly the commit docs/ida-9.5-api-check.md names
python3 tools/sdk_check.py --sdk /tmp/ida-sdk/src citations -v   # the citations into code
```

There is a third script for the *source* instead of the words:
`python3 tools/inventory_check.py` runs the six walks of
[`docs/inventory.md`](/docs/inventory.md) -- the bodies that do nothing, the
parameters nobody reads, the comments that admit something, the literals that
bound a run, the words that travel between functions, the definitions no line of
the package reads -- and fails unless every
finding is in its list with a sentence, and every line §1, §5 and §6 cite is a
line that still holds what the row says -- the definition of the name, the
assignment of the number (round 255); `counts` writes the table of §9 and then
holds it, and `lists` prints the four lists of what is not known yet as four
lines (item 102 of the API document).

A seventh question needs a *run* rather than a reading, and it is the one that
found round 191's dead code: it names every definition whose body no measured
line ever executes -- dead code, or a test nobody wrote.  Its input is the
coverage JSON of `tests/run_tests.py`, and it answers `0` on this tree.

```bash
python3 tools/inventory_check.py            # the six walks, against the list, and the lines it cites
python3 tools/inventory_check.py lists       # the four lists of what is not known yet, counted
python3 tools/inventory_check.py counts      # the table of §9 of docs/inventory.md
python3 tools/inventory_check.py executed --coverage /tmp/cov.json   # no unrun body
python3 tools/inventory_check.py branches --coverage /tmp/cov.json   # §10's table
python3 tools/inventory_check.py missed --coverage /tmp/cov.json     # §12's table
python3 tools/bounds_check.py check          # each row of §5 against the line it cites
python3 tools/census.py check                # every integer literal, and what accounts for it
python3 tools/rows_check.py check            # the rows of docs/real-ida-checks.md
python3 tools/tables_check.py check          # the tables of the five documents, as tables
python3 tools/whitespace_check.py check      # where every line and every file stops
python3 tools/encoding_check.py check       # every text file this tree opens, with a name for its bytes
python3 tools/timeout_check.py check        # every process this tree spawns, with a bound on it
# and, inside a real IDA: File > Script file > tools/ida_probe.py -- the eight open
# doubts of §6 of docs/inventory.md, as one script that prints its evidence
```

Which feature is proven by what is written down in one table: the sixteen
features, the entry point of each, the tests behind it and the section of
`docs/real-ida-checks.md` that would prove it on a real IDA are item **66** of
`docs/ida-9.5-api-check.md`. Its last column is a list of questions, not of
answers: of the 145 rows there, the ones rounds 114-118 answered are
9.70-9.78, row 9.79 is the one round 121 added, 9.80 asks what a real IDA
names a function it makes at an empty slot (round 133), 9.81 asks what
`mkdir()` answers for a folder that is already there (round 135), 9.82 asks
how a demangler spells an operator's name (round 136), 9.83 asks what
`get_path()` answers when the session moves to another database (round 137),
9.87 asks what `is_ident()` says about a control character (round 145),
and 9.93 asks what it says about the `<` and `>` of a template instance's name
(round 237),
9.88 asks whether a class with two base classes shows its two vftables at
offsets 0 and 8 and what a duplicate name is answered (round 146), and 9.90 asks
which name a prefix guess picks when two prefixes fit (round 168), 9.91 asks
what a live IDA hands back for a locator whose bytes cannot be read (round
184), and 9.92 asks whether `get_chooser_rows()` takes a caption or the object
`get_chooser_obj()` answered (round 189), and 9.94 asks which base the array
states at each vftable of a class whose plain base has a virtual base of its
own (round 282).  9.95 asks whether the class's own row names every base
when a virtual base and plain ones meet in one class (round 283).  9.96 asks what a compiler writes when two
bases share one virtual base (round 284).  9.97 asks what a class keeps when the
counts of its base class array do not add up (round 285).  The two
files that list these questions are held in agreement by
`python3 tools/rows_check.py check`: the rows are contiguous and appear once,
every `row N.M` the docs, the tests and the tools name exists in the checklist,
every row of §6 of [`docs/inventory.md`](/docs/inventory.md) names one --
round 168 found two that did not -- and every `@probe` function of the script
is one the script's `PROBES` tuple runs, because a probe that is written and
never run is a row whose evidence exists and nothing prints (round 190).  Since
round 235 it also holds every `module.py:NNN` citation §6 makes against the line
it names: `PINS` quotes a fragment of each of the twelve, a citation with no pin
is a complaint and a pin no row cites is a complaint, because four of the eight
rows pointed at lines the parse had moved past in rounds 233 and 234 and the
citation check, which asks only whether the line exists, had nothing to say.

A fourth script reads the *shape* of the documents rather than their words, and
it was the last thing nothing looked at: `python3 tools/tables_check.py check`
holds the five documents to what a markdown table is -- a header row, the
`| --- |` line under it, and rows as wide as that header, every row closed with
its pipe, every fence closed.  Round 256 found twenty-five rows and tables in
four of the five documents (the README had none), in six shapes, each one a
defect a reader could see and no test could: a blank line in the middle of a
table, which ends it (four tables -- §2 and §5 of the inventory, the summary and
the calls of the API document -- and 40 rows of one of them were written at no
indent under a header written at four), an edit that wrapped a row over more than
one line (four rows, among them the `literals` row of §9), two rows of the
checklist whose last cell was cut off mid-sentence, a stray `|` inside a cell
(thirteen rows -- nine of them a description in `tests/README.md` split in two),
a header with one column more than its delimiter, and two rows of
`tests/README.md` wrapped over four lines.  `tests/test_docs.py` reads the words
and a word is the same word whether or not the line it is on renders, which is
why this walk is a separate one.

A fifth script reads neither a word nor a shape but an end.  It holds every
text file to where the lines stop, and the command for it is
`python3 tools/whitespace_check.py check`: in markdown exactly two spaces are a
line break and a single one is a typo, no line of anything else ends in
whitespace, a `.py` holds no tab, no file carries a carriage return, and every
file ends in one newline.  A picture has no lines in it and is not asked.
Round 259 found ten ends nothing had looked at: seven lines of the README, the
API document and a test that stopped in a space no format gives a meaning to, a
JSON file written throughout with carriage returns, a module that ended in a
blank line, and the licence, which stopped without a newline.  Two of the seven
were the words of `sdk_check` itself -- its `calls:` and `signatures:` lines
printed `0 unknown: ` and `0 nowhere: `, a colon and a space in front of
nothing, and the block of the API document that quotes the lines verbatim had
copied the space.  It prints `0 unknown` and `0 nowhere` now.

The sixth gate reads the bytes a line is made of rather than the line: Python's
`open()` decodes with whatever the machine's default is -- cp1252 on a Windows
install, UTF-8 on most others -- so a fixture that is ASCII passes everywhere
and the first non-ASCII character in one is a `UnicodeDecodeError` on somebody
else's machine, with nothing to point at.  The command is
`python3 tools/encoding_check.py check`, and it holds every text call to naming
its `encoding=`, through the syntax tree, so a call that wraps over three lines
or writes its mode as a keyword is read the same as a one-line `open()`.  Round 260 found **56** of them, all in
`tests/` and none in the package or the tools -- twenty-eight in `test_sdk_check`,
six each in `test_port` and `test_sentences_tool`, and the rest over five more
files -- and all 56 say `utf-8` now.  A binary mode is not text and is not
asked: sixteen calls read bytes and are left alone.

The seventh gate reads what a call can do rather than what it says.  A child
process that never ends looks like nothing at all from the outside: CI sits
there until its own limit and the mutation walk sits there too, and "the test
did not notice the mutation" and "the test is still running" are opposite facts.
`python3 tools/timeout_check.py check` asks every `subprocess.run`, `subprocess.call`,
`subprocess.check_output`, `subprocess.check_call` and `Popen` to name `timeout=`; refuses
`os.system` and `os.popen` outright, because no bound can reach a command
handed to a shell; and refuses `input` anywhere, because CI's stdin is not a
terminal.  Round 261 found the walk's own spawn unbounded -- the one that runs a
mutated copy of this suite, once per case -- and a `git` call in `test_hygiene.py`
in the same shape; both name a bound now, and a case whose tests do not finish
answers `hung`, which is neither of the two words the walk used to have.

It is standard library only and compares, in both directions: every IDAPython
call in the plugin against the Python signature in the SDK's `apidoc/`,
`pywraps/` and `python/` (arity, missing required arguments, unknown keywords)
-- and says of every other call site which of three things it is: a call into
this repository's own `ida_compat`, the construction of an SDK class, or a
function the SDK documents in C++ only -- so the uncovered count is a list of
known blind spots, not a remainder. A name is looked up in all three places it
can be (the export list, a header, the module's own Python source, aliases
included), in both directions: every name the plugin calls, and every
module-level function the mock defines, because a mock that invents an API is
a test that passes here and raises on IDA. A function the SDK documents only
under its legacy `idc` name is compared through that name, which is how the
mock's `demangle_name` turned out to accept a call IDA rejects. It also compares the names the
plugin calls against the export list, every constant the model defines against
the headers, the *signature* of every callable the model defines against the
documented one, every parameter the model declares and never reads against the
list of decisions in the docs, every IDAPython name the plugin calls against the
documentation itself (a name the docs never mention is a hole in the audit),
every `file.hpp:NNN` citation in the docs, the plugin and the tests against the
cited line, every phrase the docs put in quotation marks next to a citation
against the file that citation names, and — with `counts` — the numbers it prints against the block in
[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md) that quotes them, so a
table left behind by a previous round is a red check instead of a stale table. A
mismatch is a non-zero exit code; what it
found is in that same file, §4.

> [!NOTE]
> The harness models IDAPython, it is not IDAPython. It verifies the logic
> (addresses, offsets, flags, hierarchy walking, reports, renaming, comments,
> folder moves) and it verifies that every IDAPython name the plugin uses
> exists in the 9.5 model, but it cannot verify the real Qt widgets, the
> Hex-Rays rendering or IDA's own type application. A final check on a real
> IDA 9.5 with a large MFC/STL binary is still recommended.

[`docs/real-ida-checks.md`](/docs/real-ida-checks.md) is that check, item by
item: what to look at in a real IDA, what the plugin should show, and what to
write down when it does not — for the structures, the RTTI, the three PDB
rounds, the widgets and the exports.

[`docs/inventory.md`](/docs/inventory.md) is the list a reader of the code
wants: every place the plugin answers with nothing (and the SDK line that makes
the empty answer the right one, or the wrong one it fixed), every number that
decides behaviour with what happens at its bound, every name nothing in the
package calls, and the open questions only a real IDA can settle.  Round 163
wrote it and fixed what it found: 13 lines of dead code, three editing callbacks
that answered `None` where the SDK documents `(changed, selection)`, a dirspec
whose `get_attrs()` returned `None` instead of an empty string, a selection
callback that could raise `TypeError` on an inode it did not have, a model
constant that was the tuple an example *returns* rather than the `0` the SDK
defines, and `MAX_BASE_CLASSES` -- the one bound no test had ever reached.

[`docs/ida-9.5-api-check.md`](/docs/ida-9.5-api-check.md) is the other half:
every IDAPython call, constant and version claim the plugin relies on, compared
against the official IDA 9.5 SDK (the headers, the `idc` wrappers, the complete
export list, the official examples and the Python layer's own deprecation table
of 134 names), with the file and line that documents each one — and the 183 things that comparison fixed. Round 112 also turned the
sweep on `pyclassinformer_plugin.py` itself: the file IDA loads was outside it,
so its calls and citations were the only ones nobody had compared, and the two
names it had never mentioned (`detach_action_from_toolbar`, `unregister_timer`)
are documented now.

## Note
- I **WILL NOT** support parsing GCC's RTTI. **DO NOT** open an issue about it.
- I **WILL NOT** support beta versions of IDA. **DO NOT** open an issue about it.
- I **WILL NOT** support IDA free and IDA demo except for IDA Classroom Free because they do not have IDAPython.
- Some code is from SusanRTTI and the output table is similar to Class Informer.  
[https://github.com/nccgroup/SusanRTTI](https://github.com/nccgroup/SusanRTTI)  
[https://sourceforge.net/projects/classinformer/](https://sourceforge.net/projects/classinformer/)
