# Every IDA API this plugin uses, checked against the IDA 9.5 SDK

The offline suite models IDAPython, so on its own it can only prove that the
plugin is consistent with *our model* of IDA. This document is the other half:
each IDAPython call, constant and version claim the plugin relies on, compared
against the official public SDK for **IDA 9.5**.

The reference is `github.com/HexRaysSA/ida-sdk`, commit
"Updated SDK and IDAPython with IDA 9.5.0 release" (`04c0a98`, 2026-10-26):

| Part of the SDK | What it is used for here |
| --- | --- |
| `src/include/*.hpp` | the C++ declarations and their documentation comments — the authority for signatures, argument order and semantics |
| `src/plugins/idapython/python/idc.py` | the pure-Python `idc` wrappers (`add_struc`, `add_struc_member`, …) |
| `src/plugins/idapython/api_contents.brief` | the **complete list of names the 9.5 `ida_*` modules export** (18 247 lines) — used to prove that an attribute exists |
| `src/plugins/idapython/examples/` | the official examples — used to confirm the *intended* usage of an API |
| `src/plugins/idapython/pywraps/` | the SWIG layer (`#define`s that only exist there, e.g. `FF_0OFF`) |
| the same repository at `7acfc0f` (9.2) and `2348615` (9.4) | the version claims ("9.0 removed…", "9.5 added…") |

How to repeat the existence check:

```python
# every "ida_xxx.name" the plugin references, against the 9.5 export list
import re, os
brief = set(open("api_contents.brief").read().split())
names = set()
for path in os.listdir("pyclassinformer"):
    if path.endswith(".py"):
        source = open(os.path.join("pyclassinformer", path)).read()
        names.update(m.group(0) for m in re.finditer(r"\b(ida_[a-z_0-9]+)\.[A-Za-z_][A-Za-z_0-9]*", source))
print(sorted(n for n in names if n not in brief))
```

`idc` is a plain Python module and is not in that list, so its functions were
checked against `python/idc.py` directly. Constants that only exist in
`pywraps/*.py` or that are enum members (`DIRTREE_FUNCS`) are not in
`api_contents.brief` either — those were checked in the headers.

Absence from the brief proves nothing on its own, in either direction: the
Python layer adds names the headers do not have under that spelling
(`CH_HAS_DIRTREE`, see §4.14), and it is where `Form.Execute()`'s "1 = OK"
comes from (§4.15). A name is only checked when it was found in the headers
*or* in `pywraps/` / `python/`.

These checks are a script since round 66: `tools/sdk_check.py --sdk <sdk>/src`
runs all of them against a checkout of the SDK and prints a number, so the next
round does not have to trust this file. It has twelve checks -- the eleventh
adds up what the other three cannot settle (§4.181), the twelfth compares what
they print with the block below them *and* with the numbers the table quotes:

| Check | What it compares | Result on this tree |
| --- | --- | --- |
| `calls` | every `ida_xxx.name(...)`/`idc.name(...)` call in `pyclassinformer/*.py` *and* in `pyclassinformer_plugin.py`, the file IDA loads (335 call sites; round 112 widened the sweep to it; round 229 corrected the count after the hand run had not been made for a round) against the Python signature in `apidoc/`, `pywraps/` and `python/` (877 signatures, §4.31): too many positional arguments, a missing required argument, an unknown keyword; then every called name against the export list, the module's header *and* its Python source (§4.36), and every called function against the `deprecated`/`IDA_DEPRECATED` note in its header, with the fallback analysis of §4.29 | **0 problems**; **97 of the 335 call sites are compared** with a documented signature and **132 with the C++ prototype** in the module's header, a leading return buffer taken off the parameters first (§4.76); 79 call this repository's own module (not IDAPython), 27 construct an SDK type, and **0** have neither (§4.35); the cross-check of the one rule the comparison needs is printed with it, and it is blunt: the prototype and the Python layer agree on the shape of **31 of the 75** names both describe (§4.76); **0 of the 89 called names unknown** (84 in the export list, 5 only in the module's Python source, which the export list does not list at all, §4.36), **8 deprecated** functions, **0 of them reached on 9.5** (§4.29); and since round 230 the Python layer's own table (§4.180): **134** names the SDK rewrites through `_ida_deprecated`, `_ida_deprecated_class` or `_deprecated_overload` -- **123** functions renamed, **7** of them a member of an SDK class, **5** classes, **6** overloads -- of which the same **8** called names are in it, **0** that only one of the two sources names, **0 of the 7** member renames read by the package |
| `surface` | every name the mock exposes (615) against the headers, the Python layer and the export list | **90 not in the SDK, 0 of them unexplained** (26 private, 5 `MOCK_`, 1 module, 27 database, 29 written, 2 in the table), each with the evidence printed (§4.17, §128; the newest are the two group controls `ida_kernwin._MOCK_Radio` and `._MOCK_Check` and what holds their value, `._MOCK_Group`, of round 154 (§99); then `ida_kernwin.Form.MOCK_check_form`, `._MOCK_check_group`, `._MOCK_title`, `.MOCK_compile`, `.MOCK_ids` and `._MOCK_spans`, the form-text rules of rounds 150 and 151 (§95, §96), then `ida_loader.IDB_PATH`, the path the tests move the session to of round 137 (§82), then `ida_kernwin.Choose.REFRESHED`, the refresh record of round 127 (§73), then `ida_kernwin.Form.DISABLED`, the greying-out record of round 126 (§72), then `ida_kernwin.MENUS`, the menu registry of round 116 (§62), then `ida_kernwin.TIMERS` and `ida_kernwin.HEADLESS`, the timer registry of round 112 (§58), `idc.REFUSED_MEMBERS` (§50), the jump lists `ida_kernwin.JUMPED`, `JUMP_CALLS` and `REFUSED_JUMPS` (§49), then `image.name_kind` (§4.42), `image.owner_of_name`, `image.delete_name` and `ida_name._free_variation`, §4.39) |
| `constants` | every integer constant of the mock (269) against every `#define`, `enum` and `const` of the headers and the `pywraps/` layer -- and every uppercase name of the model that is *not* an integer (39 of them) against the same table, because a name the SDK numbers and the model does not is a defect (§4.100); since round 218 a typed cast is a number too (`ea_t(-1)`, pro.h:523) | **263 compared** (4 of them through their `OBSOLETE_*` original), **0 disagree**, 6 have no integer form in the SDK, and of the **39** values that are not numbers **0** share a name with one -- the 308 uppercase names of the model are all accounted for |
| `signatures` | every callable the mock defines (272) against the Python signatures of `apidoc/`+`pywraps/`+`python/`, and against the signature the same function is documented with under another module's name (§4.37): a different number of *required* arguments, then different parameter names; since round 216 also against the C++ the binding is generated from -- a `pywraps/py_*.hpp` wrapper a `swig/*.i` renames, the module header's own declaration, or (round 217) the body of the class the key names, `ida_typeinf.tinfo_t.get_size` against `size_t get_size() const;`; then every module-level function it defines (121) against the three places a name can be: the export list, a header, the module's Python source | **0 with a different required count** (the three round 207 found, `Form`'s three, are fixed; and the two round 216 found, `apply_tinfo()`/`parse_decls()`, are fixed too), 1 with different parameter names (a hint: `create_struct`'s third), 3 are SWIG `*args` (not comparable), **45 compared directly**, **18 through their `idc` name** (§4.37) and **128 with the C++ declaration** (1 a `pywraps/` wrapper, 76 a header, 51 a method of the class its key names), 1 accepting fewer arguments than the SDK (the model's `Choose` takes 5 of the 15), **78 not resolvable, and 0 of them unclassified** (round 223 asked the 41 "names neither the Python layer nor a header mentions" what each one was: **3** the SDK exports by name and no header or Python file states a signature -- `ida_kernwin.UI_Hooks.hook`, `.unhook` and `chooser_row_info_vec_t.size`, which the export list has, the same list the `surface` row trusts, so the two checks no longer disagree about one name; **36** the model's own, of which **35** by one of three rules -- a `MOCK_` knob, a name with a leading `_`, a member of `_StdDirtree` -- and **1** named one by one, `udt_type_data_t.append`; **36** Python protocol methods; **3** a name that belongs elsewhere -- no longer "63 documented only for another module", of which 33 were `__init__` matched against `qfile_t.__init__`); **every one of the 122 module-level functions exists** (107 in the export list, 15 only in the Python source, §4.36); since round 207 the classes of `pywraps/` are read too, which is what put the model's own `Form` next to the SDK's (§162) |
| `arguments` | every parameter the model declares and never reads (63, in 39 functions) against the §4.30 list of decisions | **0 unaccounted** (§4.30) -- the round-70 sweep found most of them, round 71's `idc.set_member_type()` signature (§4.31) and round 77's `gtn_flags` (§4.37) added six, and round 90's `jumpto()` (§49) took two off the list by reading them |
| `coverage` | every IDAPython name the plugin calls (89) against the *documentation*: is it named anywhere? | **0 unnamed** (§4.28) -- it was 24 before this round, and the two the widened sweep found (`detach_action_from_toolbar`, `unregister_timer`) are named in §58 |
| `citations` | every `file.hpp:NNN` citation in `docs/`, `pyclassinformer/`, `pyclassinformer_plugin.py` and `tests/` (1658 of them) against the cited line | **0 hard errors** (no such file, line past the end, a range that runs past the end), **0 at a blank or brace line**; of the header citations **1084 name a symbol their module exports**, 125 are the comment for the parameter the sentence names, 449 point into code (a pywrap or the Python layer, which documents behaviour and not a name); **0** that name nothing (the eight that did were fixed in round 72, §4.32), and **112 quoted phrases, all of them in the file they cite** (§4.34), with **0 worth a look** -- the `\\\\param menupath` line of `create_menu()` used to be the one, and it is counted under the parameter comments above now that the check reads the comment a citation points at (round 121 found the row still said 1) |
| `form` | the options dialog's format string, compiled by the SDK's own `pywraps/py_kernwin_askform.py` -- imported under the mock `ida_*` modules -- against the string the mock's model of `CompileEx()` writes for the same text | **the two agree character for character** (§4.97); the SDK's string gives every field its own id (15 of 15), one `%/` and no colon in a label -- the three things round 149's text broke |
| `controls` | the mock's two group controls (a radio group and a checkbox group) against the SDK's own classes in `pywraps/py_kernwin_askform.py`: six writes, and what each group, each item and the group's integer answer after every one of them | **the two answer the same** (§4.99) -- which they did not: a radio item kept a flag of its own in the mock, so `alldata.selected = False` was an answer the SDK does not have, and the dialog opened on "All data sections" for every run |
| `answers` | every `ida_xxx.name(...)`/`idc.name(...)` call of a function whose header documents what it returns, every `alias.name(...)` call of this repository's own modules whose function returns a value at all, and every `self.method()`/`cls.method()` a class makes of its own methods, written as the whole of an expression statement -- an answer nobody reads -- against the three lists of decisions, `UNREAD`, `UNREAD_LOCAL` and `UNREAD_METHOD`: what the plugin does when an answer is ``False`` must be either visible in the code or written down | **31 dropped answers of IDA's over 7 calls, 17 of the package's own over 9 functions and 13 of its methods over 2, all 18 keys with a reason, 0 without** (§158, §159, §160): `add_func()` twice (the effect is the answer: `get_func_start()` says whether the function is there), the toolbar pair (cosmetic, item 47), the teardown's `unregister_action()`/`detach_action_from_menu()`/`unregister_timer()`, and `msg()` -- whose header documents the number of bytes it wrote, which is not an answer at all; of the package's own, `apply_struct()` (the answers are kept in `_UNTYPED`), `apply_member_types()` (cosmetic by its own docstring), `ensure_dir()`, `show_pci_chooser_t()` (the window keeps the reference), `pci_config.save()` and `remember_export()` (both print their own warning), `pci_report.export()` and `export_last()` (the sentence is inside them) and `run_pci()` (a compatibility path); of the methods, `mc_tree_t.add_item()` -- its two answers each print one line per answer and per database -- and `pci_plugin_t.make_the_menu()` -- the answer is recorded in `_MENU_ANSWER` and said when the menu is refused; an entry whose call starts reading its answer fails the check, in all three lists, so none of them can outlive its reason |
| `overrides` | the twelve classes the plugin derives from IDA's -- `my_dirspec_t(dirspec_t)`, `mc_tree_t(Choose)`, the four `action_handler_t`s, `pci_form_t(Form)`, the two `UI_Hooks`, `pci_plugin_t(plugin_t)` and `pci_plugmod_t(plugmod_t)`, the last through the `g_obj` alias -- name by name: every method of theirs against the members `api_contents.brief` lists for that class (`ida_kernwin.Choose.OnGetLine`, 65 members under `Choose`, 74 under `Form`) *and* against the C++ class its header declares, because the export list has no member for `plugmod_t` at all and only `run` and `term` for `plugin_t` (§161); every pure virtual of that C++ class; and every own name against the places the package names it, with `OWN` for the two a script outside this tree may still call; then, since round 207, the *shape* of every callback -- how many arguments IDA hands it -- against the Python stub, or the C++ declaration, or the SDK's own examples, in that order (§162) | **48 of their 80 methods are the base's, 32 their own (28 named elsewhere, 2 a protocol, 2 on the list, 0 neither); 0 names that differ only by case; 7 pure virtuals of 3 C++ bases, all implemented; 15 class attributes, 5 of them fields the kernel reads, 0 of the rest unexplained; of the 48 the 8 constructors are this package's own and the other 40 are compared with a shape (31 a Python signature, 7 the C++ declaration, 2 the SDK's own examples), 0 differently shaped, 0 with no shape** (§161, §162) |
| `unknowns` | the three lists that end in "the rest are named, one by one" -- the **78** callables the model defines that no header, Python file or wrapper gives a signature to (`signatures`), the **90** names the model exposes that the SDK does not have (`surface`) and the **6** constants no header gives a number to (`constants`) -- gathered into one table, in `docs/inventory.md` §13, where a reader can see the whole of what is still unknown instead of three counts in three summaries (§4.181) | **174** names -- **78** callables, **90** surface names, **6** constants -- each with the reason it is still unknown, and **0** without one; **37** of them the SDK names all the same (**22** on the model's own class, **9** on the public base of a private one, **1** on another class of the module, **4** on the `qvector` instantiation an SDK class derives from -- round 249 follows a header's `qvector` through the `swig/*.i` line that names the instantiation to the member it lists -- and **1** by the SDK's own code using it), which the row's reason now says; the table is written by `unknowns --update` and compared row by row by `unknowns`, so a name that stops being unknown, or one that becomes unknown, is red until the table is rewritten |
The block below is what the twelve checks print on this tree, verbatim; the column
above is the same numbers in prose.  `counts` compares the block line by line and
every figure of the column against what its check prints -- the column was
compared with nothing until round 90, by which time the `calls` row said 253 call
sites where the check printed 261 and the `citations` row 624 where it printed
817 (round 91 saw the same fall behind: the call sites had gone to 263 and the
citations to 827 without the rows following).  Neither can go stale now without the script saying so:

<!-- sdk_check:begin -- written by `sdk_check.py ... counts --update`, checked by `sdk_check.py ...` -->
```text
arguments: 63 parameters of the model are never read, 63 of them are on the §4.30 list, 0 are not
calls: 335 call sites: 97 compared with a documented signature, 132 compared with the header declaration, 0 problems; 79 call this repository's own module (not IDAPython), 27 construct an SDK type, 0 have neither (0 names)
calls: the prototype and the Python layer give the same shape for 31 of the 75 names both describe; the rest are the binding doing more than dropping a return buffer (varargs, output parameters, an overload)
calls: 89 called names: 84 in the export list, 5 only in the module's Python source, 0 unknown
calls: 8 of the 89 called functions carry a deprecation note (8 only in fallbacks for older IDAs, 0 reached on this SDK):
calls: the Python layer's own table rewrites 134 names of the SDK (`_ida_deprecated`/`_ida_deprecated_class`/`_deprecated_overload`): 123 functions renamed (7 of them a member of an SDK class), 5 classes, 6 overloads; 8 of the 89 called names are in it, 0 only the table knows and 0 only the header
calls: 0 of the 7 member renames is a name the package reads, and the model exposes 0 of the 5 renamed classes
surface: 615 names the model exposes, 90 of them not in the SDK, 0 of them unexplained (26 private, 5 double, 1 module, 27 database, 29 written, 2 table)
constants: 308 names in the model, 269 integers compared (4 through their OBSOLETE_* original), 263 agree, 0 disagree, 6 not found in a header, 0 of them unexplained; 39 are not numbers, 0 of them where the SDK has one
coverage: 89 IDAPython names are called, 89 of them are named in the documentation, 0 are not
answers: 31 dropped answers of IDA's over 7 calls, 17 of the package's own over 9 functions and 13 of its methods over 2; 18 of the 18 keys have a reason, 0 do not; 0 entries no longer apply
signatures: 272 callables in the model: 45 compared with a documented signature, 18 compared with the same function documented under another module's name, 128 compared with the C++ declaration that generates the binding (1 of them a `pywraps/` wrapper a `swig/*.i` renames, 51 a method of the class its key names), 0 of the declared and 0 of the documented with a different number of required arguments, 1 with different parameter names, 1 accepting fewer arguments than the SDK, 3 are SWIG `*args`, 78 not resolvable (3 the SDK exports by name and no header or Python file gives a signature, 36 the model's own (35 by one of three rules, 1 named one by one), 36 Python protocol methods, 3 a name that belongs elsewhere), and 0 of them unclassified
signatures: of the 122 module-level functions the model defines, 107 are in the export list, 15 only in the SDK's Python source, 0 nowhere
citations: 1658 resolved, 0 hard errors, 0 at a blank/brace line; of the header citations 1084 name a symbol their module exports, 125 are the comment for the parameter the sentence names, 449 point into code (behaviour, not a name); 112 quoted phrases, 112 of them in the cited file; 0 worth a look
form: 15 fields, 15 with an id of their own, 1 '%/', the model agrees with the SDK
controls: 6 steps, 0 the mock and the SDK answer differently
overrides: 12 classes derive from an IDA class; 48 of their 80 methods are the base's, 32 their own (28 named elsewhere, 2 a protocol, 2 on the list, 0 neither); 0 names that differ only by case; 7 pure virtuals of 3 C++ bases, 0 not implemented; 15 class attributes, 5 of them fields the kernel reads, 0 of the 42 own names unexplained; 8 of the base's are constructors and 40 are compared with a shape (31 a Python signature, 7 the C++ declaration, 2 the SDK's own examples), 0 differently shaped, 0 with no shape
unknowns: 174 names this comparison cannot settle -- 78 callables, 90 surface names, 6 constants -- each with the reason it is still unknown, and 0 without one
contents: 37 of the 174 are in the SDK's own API contents or in its own use of the class -- 22 on the class the model has it in, 9 on the public base of a private class, 1 on another class of the module and not on that base, 4 on the `qvector` instantiation an SDK class derives from, 1 its own code uses -- and 137 are in nothing
in nothing: 137 names -- 26 a `MOCK_` knob of the model, 10 a Python protocol method, 37 a private name of the model, 20 a member of a class the model defines, 1 a module of the model, 0 a class the model defines, 6 a function of the model, 25 a record the model keeps for the tests, 12 a constant the model owns, and 0 not accounted for
```
<!-- sdk_check:end -->

The `calls` check is what round 64 did by hand. **59 of the 253 call sites**
land on a function whose Python signature the SDK spells out, over ten names:
43 are `ida_idaapi.require` (the pywrap's `py_idaapi.require`), and the rest
are `idc.add_struc`, `idc.add_struc_member`, `idc.del_struc`,
`idc.get_struc_id`, `idc.get_struc_size`, `ida_kernwin.ask_file`,
`ida_kernwin.set_dock_pos`, `ida_bytes.get_bytes` and
`ida_bytes.get_strlit_contents`. Until round 71 that was 7 call sites over 4
names -- the SDK documents `idc.*` in `plugins/idapython/python/idc.py`, which
this check did not read (§4.31) -- and until round 75 it was 16, because the
check looked the call up by its own name and never tried the `py_*.py` fragment
of its module (§4.35).

The other 124 call sites (54 names: `ida_bytes.get_32bit`,
`ida_funcs.get_func_name`, `ida_name.set_name`, …) are in the headers and in
`api_contents.brief` but have no Python signature anywhere, so they stay hand
checked, as in §1 below.

The 8 deprecated functions the plugin calls are `get_func` (funcs.hpp:326),
`get_func_cmt` (:392), `getn_func` (:343), `set_func_cmt` (:403),
`get_segm_by_name` (segment.hpp:1115), `get_segm_class` (:1611), `getnseg`
(:1038) and `getseg` (:989). Seven of them have an address-based replacement
that the plugin prefers, with the deprecated call kept as the fallback for
databases whose IDAPython predates it (§4.20-4.22); `get_func` stays on purpose,
see §7.

## 1. The calls

| Plugin | 9.5 declaration | Verdict |
| --- | --- | --- |
| `ida_typeinf.apply_tinfo(ea, tif, TINFO_DEFINITE)` | `apply_tinfo(ea_t ea, const tinfo_t &tif, uint32 flags)` — typeinf.hpp:2795; example `types/create_user_shared_data.py:55` | ✅ order is (address, type, flags) |
| `tif.set_udm_type(idx, type, 0, repr)` | `set_udm_type(size_t index, const tinfo_t &tif, uint etf_flags=0, const value_repr_t *repr=nullptr)` — typeinf.hpp:4335; 9.2 and 9.4: identical | ✅ four arguments, `etf_flags` before `repr` |
| `tif.create_udt(udt, BTF_STRUCT)` | `create_udt(udt_type_data_t &p, type_t decl_type)` — typeinf.hpp:4028 | ✅ |
| `tif.add_udm(udm, ETF_MAY_DESTROY \| ETF_FORCENAME)` | `add_udm(const udm_t &, uint etf_flags, size_t times, ssize_t idx)` — typeinf.hpp:4231 | ✅ |
| `udm.offset = byte * 8`, `udm.size = bytes * 8` | `uint64 offset` "member offset in **bits**", `uint64 size` "size in **bits**" — typeinf.hpp:5468-5469 | ✅ |
| `tif.get_udt_details(udt)` | typeinf.hpp:3628 (default `GTD_CALC_LAYOUT`) | ✅ |
| `tif.find_udm(udm, STRMEM_NAME)` | typeinf.hpp:3725; "**return** the index of the found member or -1"; the member is passed as `udm_t *` | ⚠️ only the index is promised — see §4.4 |
| `tif.set_named_type(None, name, NTF_REPLACE)` | `set_named_type(til_t *, const char *, int ntf_flags=0)` — typeinf.hpp:4075 | ✅ |
| `ida_typeinf.get_named_type_tid(name)` | typeinf.hpp:6488 | ✅ |
| `tif.create_ptr(target)`, `create_ptr(ptd)` | typeinf.hpp:3992/4002 | ✅ |
| `arr.create_array(result)` | `create_array(const tinfo_t &tif, uint32 nelems=0, …)` — typeinf.hpp:4003 | ✅ `nelems` defaults to 0 |
| `vrepr.set_vtype(FRB_OFFSET)`; `vrepr.ri.init(REF_OFF64\|REFINFO_RVAOFF)` | `set_vtype(uint64)` — typeinf.hpp:5423 (the getter is :5422; an earlier round looked for the name and did not find it, see §4.24); `refinfo_t::init(reft_and_flags, base=0, target=BADADDR, tdelta=0)` — nalt.hpp:1094 | ✅ and it is exactly what `examples/types/modify_struct_member.py` does for `RTTICompleteObjectLocator` |
| `ida_bytes.create_struct(ea, size, tid)` | `create_struct(ea_t, asize_t, tid_t, bool force=false)` → `create_data(FF_STRUCT…)` — bytes.hpp:1678 | ✅ |
| `ida_bytes.del_items(ea, DELIT_SIMPLE, size)` | bytes.hpp:822 (`DELIT_SIMPLE 0x0000`) | ✅ |
| `ida_bytes.get_strlit_contents(ea, -1, STRTYPE_C)` | bytes.hpp:1814; "if `len` is `size_t(-1)` it is computed from the item" | ✅ |
| `idc.add_struc(-1, name, False)` | `add_struc(index, name, is_union)` — idc.py:4130, "index: -1" | ⚠️ see §4.2 |
| `idc.add_struc_member(sid, name, -1, flag, base, 4, -1, 0, REF_OFF32)` | idc.py:4184; "offset of the new member … -1 means to add at the end"; "if is_off0(flag) then typeid specifies the offset base" | ⚠️ see §4.2 |
| `idc.get_struc_id` / `del_struc` / `get_struc_size` | idc.py:3883 / 4154 / 3901 | ✅ still there in 9.5 |
| `ida_kernwin.get_chooser_rows(cri, caption, what)` + `row.texts` / `row.attrs.color` | kernwin.hpp:7462 (out parameter first) and `chooser_row_info_t{texts, attrs, icon}` — kernwin.hpp:3379, exported at api_contents.brief:11242-11251; `\param what` is "**Either one of the GCRF_ flags, or a row index**" — kernwin.hpp:7459, `\return Success` :7460, "one entry per returned row" :7457, and `GCRF_HIGH_BIT` is what separates a flag from an index (:3402) | ✅ out-parameter first; ⚠️ the plugin's first call passes `0`, so it asks for **row index 0** (a cheap probe for whether the chooser has rows), not for a flag — §4.28, and §7 for the append question; both answers are read since round 100 (a `False` is not an empty chooser) |
| `ida_idp.ph.id == PLFM_ARM` | `processor_t ph`; example `disassembler/ana_emu_out.py:50` does the same | ✅ |
| `ida_dirtree.DIRTREE_FUNCS` / `DIRTREE_NAMES` | `dirtype_t` — dirtree.hpp:681-682 | ✅ |
| `jumpto(ea)` | `bool jumpto(ea_t ea, int opnum=-1, int uijmp_flags=UIJMP_ACTIVATE)` — kernwin.hpp:5337, doc :5331, `opnum` :5333, `uijmp_flags` :5334, "``\return`` success" :5335; `idc.jumpto` is an alias (idc.py:573). The answer is read through `ida_compat.jump_to()` and said when it is `False` | ✅ two arguments defaulted, and the two that are not passed are the ones the model now records (§49) |
| `ida_idaapi.PLUGIN_DRAW` / `PLUGIN_MULTI` | py_idaapi.py:335 / 342 (+ loader.hpp:624) | ✅ |
| `ida_kernwin.ask_yn(1, ...)` (round 55: the port asks before it writes) | `AS_PRINTF(2, 3) inline int ask_yn(int deflt, const char *format, ...)` — kernwin.hpp:8391; "\return the selected button (one of \ref ASKBTN_)"; `ASKBTN_YES 1` / `ASKBTN_NO 0` / `ASKBTN_CANCEL -1` — kernwin.hpp:8359-8361 | ✅ the answer is compared with `1`, so No and Esc both mean "write nothing" |
| `ida_bytes.set_cmt(ea, text, True)` (round 55: the port's hierarchy comment) | `set_cmt(ea_t ea, const char *comm, bool rptble)` — bytes.hpp:2285; `rptble` "is repeatable?" | ✅ the repeatable comment is the one the plugin's own non-repeatable comment of the same address does not use (`set_cmt(..., False)` in `pci_annotate`), so the ported hierarchy cannot replace the description |
| `ida_name.set_name(ea, name, SN_NOWARN)` (the port's names, and `method_classifier`'s) | `set_name(ea_t ea, const char *name, int flags=0)` -- name.hpp:51; `SN_NOWARN 0x100` -- name.hpp:73 | ✅ validated, no warning dialog per name, and the name is read back after the write (§4.39). Until round 80 the call passed `SN_NOCHECK\|SN_FORCE`, which stores the name with an invalid character replaced by `_` (name.hpp:57) or a duplicate renamed with a `_1` suffix (name.hpp:81) -- in both cases a name nobody asked for (§4.39) |
| `ida_name.is_ident(name)` (round 60: the gate before a name is written) | `bool is_ident(const char *name)` — name.hpp:233, "Is a valid name? (including ::MangleChars)"; exported at api_contents.brief:14046 | ✅ the database's own `ida.cfg` answers which characters a name may have — the only authority, see §7 |
| `ida_funcs.get_func_start(ea)` (through `ida_compat.func_start()`) | `idaman ea_t ida_export get_func_start(ea_t ea);` -- funcs.hpp:822, "if `ea` is in a tail chunk, returns the owning function's start address" (:818), `BADADDR` when there is no function (:820); the documented replacement for the deprecated `get_func()` (:326) | ✅ same answer as `get_func(ea)->start_ea` for every call site (§4.29); the pointer form stays for IDAs without the address API |
| `ida_kernwin.action_desc_t(name, label, handler, shortcut, tooltip)` + `register_action(desc)` / `unregister_action(name)` | `struct action_desc_t` — kernwin.hpp:5053; `bool register_action(const action_desc_t &desc)` — :5647; `bool unregister_action(const char *name)` — :5657; the apidoc builds one with three arguments for a dynamic action (`apidoc/ida_kernwin.py:401`) | ✅ the plugin passes `(name, label, handler, None, label)`, so `shortcut` is empty and the tooltip repeats the label; a `False` answer is the "not registered" case the plugin reports once |
| `attach_action_to_menu("PyClassInformer/", name, SETMENU_APP)` / `detach_action_from_menu("PyClassInformer/", name)` (round 116 took the path out of `Edit/Plugins/`) | `attach_action_to_menu(const char *menupath, const char *name, int flags=0)` — kernwin.hpp:5754-5760; `detach_action_from_menu(const char *menupath, const char *name)` — :5768-5774 | ✅ the pair is symmetric (same path, same name), which is what makes the unregister path work |
| `attach_action_to_popup(widget, popup_handle, name)` | `attach_action_to_popup(TWidget *, TPopupMenu *, const char *name, const char *popuppath=nullptr, int flags=0)` — kernwin.hpp:6090-6095 | ✅ the two optional arguments default to appending to the popup, which is what a plugin wants |
| `ida_kernwin.get_screen_ea()` (the navband of the result window) | `inline ea_t get_screen_ea()` — kernwin.hpp:5374 | ✅ |
| `ida_kernwin.get_kernel_version()` (the last fallback of `get_sdk_version()`) | `ssize_t get_kernel_version(char *buf, size_t bufsize)` — kernwin.hpp:1424 (the Python wrapper returns the string) | ✅ it is only asked when `ida_pro.IDA_SDK_VERSION` is missing (§4.1) and the string is parsed defensively |
| `ida_kernwin.chooser_row_info_vec_t()` | `typedef qvector<chooser_row_info_t> chooser_row_info_vec_t` — kernwin.hpp:3398 | ✅ it is the 9.5 out-parameter type of `get_chooser_rows()` (`qstrvec_t` was the 8.x one) |
| `ida_bytes.get_full_flags(ea)` + `is_code(F)` / `is_dword(F)` / `is_qword(F)` + `get_word/get_dword/get_qword(ea)` | `inline flags64_t get_full_flags(ea_t ea)` — bytes.hpp:289 (`get_flags_ex(ea, GFE_VALUE)`); `is_code(flags64_t F)` — :763; `is_dword(F)` / `is_qword(F)` — :1537-1538; `get_word/get_dword/get_qword(ea_t)` — :376/:383/:390 | ✅ one `get_full_flags()` per address, then the `is_*` predicates on that value — the header's own idiom (`is_code_ea()`/`is_dword_ea()` are just that, :764/:1553) |
| `ida_segment.get_segm_qty()` | `int get_segm_qty()` — segment.hpp:981, not deprecated; the valid range is documented as `(0..get_segm_qty()-1)` at :1035 | ✅ it is only used as the bound of `get_segment_info_by_num()` |
| `ida_nalt.get_imagebase()` / `ida_nalt.get_input_file_path()` | `inline ea_t get_imagebase(void)` — nalt.hpp:1439; `inline ssize_t get_input_file_path(char *buf, size_t bufsize)` — :1411 | ✅ the image base is added to the RVA; the input path is only used as the cache key, so a `None` from the wrapper cannot leak into the report |
| `ida_auto.auto_wait()` | `bool auto_wait(void)` — auto.hpp:238 | ✅ called before parsing so that the address range the plugin scans is final; the return value is not needed |
| `ida_ida.inf_get_filetype()` / `ida_loader.get_file_type_name()` | `inline filetype_t inf_get_filetype()` — ida.hpp:705; `size_t get_file_type_name(char *buf, size_t bufsize)` — loader.hpp:501 | ✅ compared with `f_PE` (ida.hpp:48) before the RTTI scan, and the name is only printed |
| `ida_typeinf.ptr_type_data_t()` (`taptr_bits = TAPTR_PTR32`) | `struct ptr_type_data_t` with `tinfo_t obj_type` and `uchar taptr_bits = 0  ///< TAH bits` — typeinf.hpp:4785-4790; `TAPTR_PTR32 0x0020` — :582 | ✅ `0x20` is inside `TAH_ALL 0x7FF0` (:601), so the field and the constant belong together; the descriptor is then passed to `create_ptr(ptd)` (:4002) |
| `ida_bytes.get_byte(ea)` (the `0x48`/`0xE8` prefix scan) | `idaman uchar ida_export get_byte(ea_t ea);` — bytes.hpp:361 | ✅ a single byte, which is all the RTTI and call-at scans need |
| `ida_idaapi.require("pyclassinformer")` (both entry points) | `def require(modulename, package=None)` — py_idaapi.py:50, Python side of the SDK, not a header | ✅ the module is loaded before the symbols are used, and the plugin's own `ida_compat` does the same with `importlib` for the package that has no `require` (9.x keeps it, so the call stays) |
| `ida_name.demangle_name(symbol, 0)` (the class of a vftable symbol) | `int32 demangle_name(qstring *out, const char *name, uint32 disable_mask, demreq_type_t demreq=DQT_FULL)` — name.hpp:792; `DQT_FULL 2` "really demangle", `DQT_COMPILER 0` — name.hpp:778-780 | ✅ `0` disables no part of the name and `DQT_FULL` is the default, so the whole symbol is demangled |
| `ida_funcs.get_func_name(ea)` / `ida_name.get_short_name(ea)` (the name of a slot) | `ssize_t get_func_name(qstring *out, ea_t ea)` — funcs.hpp:516; `get_short_name(qstring *out, ea_t ea, int gtn_flags=0)` — name.hpp:389 | ✅ the Python wrapper returns the string; both are the name **as the database stores it**, which is what the port file carries |
| `ida_funcs.add_func(ea)` (the port's `add_funcs` option) | `inline bool add_func(ea_t ea1, ea_t ea2=BADADDR)` — funcs.hpp:1789 | ✅ the second address defaults to letting IDA find the end |
| `ida_funcs.get_func_flags(ea)` / `set_func_flags(ea, flags)` (round 60: `FUNC_LIB`) | `uint64 get_func_flags(ea_t ea)` — funcs.hpp:884, "flags, or 0 if no chunk at ea"; `bool set_func_flags(ea_t ea, uint64 flags)` — funcs.hpp:917, and its `\return success` is funcs.hpp:915; exported at api_contents.brief:6622 / 6735 | ✅ the address form. `func_t.flags \|= …` + `update_func()` is what 9.5 **deprecates** (funcs.hpp:326 for `get_func`, :413 for `update_func`, "Use get_func_start() or get_func_entry_info()") — see §7 |
| `idautils.Names()` (the vftable symbols) | `def Names()` — `plugins/idapython/python/idautils.py:261` | ✅ pure Python over `ida_name`, no version risk |
| `ida_segment.get_segment_info(si, ea, GSI_NAME \| GSI_SCLASS)` (round 64: the segment of an address) | `bool get_segment_info(segment_info_t *out, ea_t ea, int flags=0)` — segment.hpp:1012; `GSI_NAME 0x0001` / `GSI_SCLASS 0x0002` — :996-999, "By default, only fields present in segment_t are filled"; `segment_info_t::get_name()` :190, `get_sclass()` :203, `get_bitness()` :224, `get_flags()` :239 | ✅ the strings are only filled when they are asked for, which is why the flags are passed; `getseg(ea)` (:989) is what 9.5 deprecates, see §4.20 |
| `ida_segment.get_segment_info_by_num(si, n, GSI_*)` | `bool get_segment_info_by_num(segment_info_t *out, int n, int flags=0)` — segment.hpp:1048 | ✅ the replacement for `getnseg()` (:1038), which "can slow down the debugger" |
| `ida_segment.get_segment_ea_by_name(name)` | `ea_t get_segment_ea_by_name(const char *name)` — segment.hpp:1122, "segment start_ea, or BADADDR if not found" | ✅ the replacement for `get_segm_by_name()` (:1115); the address is then read with `get_segment_info()` |
| `ida_funcs.get_func_ea_by_num(n)` + `get_func_flags(ea)` (round 64: the colour of a library row) | `ea_t get_func_ea_by_num(size_t n)` — funcs.hpp:865; `uint64 get_func_flags(ea_t ea)` — :884; `size_t get_func_qty(void)` — :348 (not deprecated) | ✅ the replacement for `getn_func()` (:343), see §4.21 |
| `ida_funcs.get_func_cmt_ea(ea, repeatable)` / `set_func_cmt_ea(ea, text, repeatable)` (round 56: the analyst's comments) | `ssize_t get_func_cmt_ea(qstring *buf, ea_t ea, bool repeatable)` — funcs.hpp:958; `bool set_func_cmt_ea(ea_t ea, const char *cmt, bool repeatable)` — funcs.hpp:968. The `func_t *` forms are **deprecated** in 9.5 ("Use get_func_cmt_ea() for safer access", funcs.hpp:390 / 401) but still exported | ✅ the address form is preferred when the module has it and the `func_t *` form is the fallback for older databases (the same pattern as `ida_xref.XREF_EXACT`) |

## 2. The constants

The mock (`tests/mock_ida/`) had invented values for several of these. It now
carries the real ones, so a test that pins an argument pins what IDA would
receive. Since round 62 the whole table is compared by a script rather than by
eye: every integer constant the mock defines, against every `#define`,
`enum` and `const` in the 74 headers of `src/include/` and in `pywraps/` (269
integers: 261 compared, 4 of them through their `OBSOLETE_*` original, **0
disagreements**; the other 8 have no integer form in the SDK -- `BADADDR` and
`BADIDX` are `ea_t(-1)`/`uval_t(-1)` casts, `KIND_*`, `MOCK_EXECUTE_RESULT` and
`WAIT_CALLS` are model-only).

Round 164 closed the other half of the question. The model has 39 more
uppercase names, and they are not numbers: the records the tests read
(`MESSAGES`, `CHOSERS`, `NAME_CHARS`, `_CHOOSER_CALLBACKS`). They used to be
skipped without a word, which is how a tuple could stand where the SDK has a
scalar (§4.100); they are compared now, and **0** of them shares a name with a
number in 9.5 -- a name that is both would be the defect. The rows below are
the ones the plugin itself reads.

| Constant | 9.5 value | Evidence |
| --- | --- | --- |
| `ida_xref.XREF_EXACT` | `0x20` | xref.hpp:217 |
| `ida_typeinf.TAPTR_PTR32` / `TAPTR_PTR64` | `0x20` / `0x40` | typeinf.hpp:582-583 |
| `ida_typeinf.FRB_OFFSET` … `FRB_STRLIT` | `0x9` … `0xA` | typeinf.hpp:5381 |
| `ida_typeinf.NTF_REPLACE` / `NTF_TYPE` | `0x4` / `0x1` | typeinf.hpp:2335-2340 |
| `ida_typeinf.ETF_MAY_DESTROY` / `ETF_FORCENAME` / `ETF_AUTONAME` | `0x4` / `0x20` / `0x40` | typeinf.hpp:2981-2996 (`enum etf_flag_t : uint`: `ETF_MAY_DESTROY` :2988, `ETF_FORCENAME` :2991, `ETF_AUTONAME` :2992) |
| `ida_typeinf.STRMEM_NAME` | `0x3` | typeinf.hpp:3737 |
| `ida_typeinf.TERR_*` | `0`, and **negative** error codes (`-1` … `-9`) | typeinf.hpp:2394-2404 |
| `ida_typeinf.BT_*` / `BTF_*` | `BT_COMPLEX 0x0D`; `BTF_INT32 = BT_INT32\|BTMT_SIGNED` | typeinf.hpp:287, 401 |
| `ida_nalt.REF_OFF8/16/32/64` | `10` / `1` / `2` / `9` | nalt.hpp:1001-1011 |
| `ida_nalt.REFINFO_RVAOFF` / `REFINFO_NOBASE` | `0x10` / `0x80` | nalt.hpp:1038-1048 |
| `ida_bytes.FF_0OFF` / `FF_STRLIT` | `0x00500000` / `0x50000000` | pywraps/py_bytes.hpp:102, bytes.hpp:1503 |
| `ida_bytes.BADADDR` | **does not exist** (only `ida_idaapi.BADADDR`) | absent from api_contents.brief; 99 official uses of `ida_idaapi.BADADDR` |
| `ida_name.SN_*` | `SN_CHECK 0x00`, `SN_NOCHECK 0x01`, `SN_PUBLIC 0x02`, `SN_NON_PUBLIC 0x04`, `SN_WEAK 0x08`, `SN_NON_WEAK 0x10`, `SN_AUTO 0x20`, `SN_NON_AUTO 0x40`, `SN_NOLIST 0x80`, `SN_NOWARN 0x100`, `SN_LOCAL 0x200`, `SN_IDBENC 0x400`, `SN_FORCE 0x800`, `SN_NODUMMY 0x1000`, `SN_DELTAIL 0x2000`, `SN_MULTI 0x4000`, `SN_MULTI_FORCE 0x8000` | name.hpp:56-86 (round 60: the mock carried a pre-9.0 numbering — `SN_NOCHECK 0x02`, `SN_FORCE 0x04`, `SN_NOWARN 0x01`, and `SN_NON_PERSISTENT`/`SN_AUTO_OK`, which 9.5 does not have) |
| `ida_name.MAXNAMELEN` | `512` | name.hpp:26 |
| `ida_funcs.FUNC_*` | `FUNC_NORET 0x1`, `FUNC_FAR 0x2`, `FUNC_LIB 0x4`, `FUNC_STATICDEF 0x8`, `FUNC_FRAME 0x10`, `FUNC_USERFAR 0x20`, `FUNC_HIDDEN 0x40`, `FUNC_THUNK 0x80`, `FUNC_BOTTOMBP 0x100`, `FUNC_NORET_PENDING 0x200`, `FUNC_SP_READY 0x400`, `FUNC_FUZZY_SP 0x800`, `FUNC_PROLOG_OK 0x1000`, `FUNC_PURGED_OK 0x4000`, `FUNC_TAIL 0x8000`, `FUNC_LUMINA 0x10000`, `FUNC_OUTLINE 0x20000`, `FUNC_REANALYZE 0x40000`, `FUNC_UNWIND 0x80000`, `FUNC_CATCH 0x100000`, `FUNC_OVERSIZED 0x200000`, `FUNC_RESERVED 0x8000000000000000` | funcs.hpp:112-153 (round 60: the mock had `FUNC_LUMINA 0x8000`, which is `FUNC_TAIL`, and a `FUNC_STATIC` the SDK does not define — `get_func_colors.py` compares `FUNC_LUMINA`, so the wrong bit modelled a Lumina function as a tail chunk) |
| `ida_kernwin.CH_*` (chooser flags) | `CH_MODAL 0x1`, `CH_KEEP 0x2`, `CH_MULTI 0x4`, `CH_ATTRS 0x20`, `CH_CAN_INS 0x100`, `CH_RENAME_IS_EDIT 0x40000`, `CH_NO_SORT 0x20000000` | kernwin.hpp:3202-3269 |
| `ida_kernwin.CH_HAS_DIRTREE` / `CH_TM_FULL_TREE` / `CH_NON_PERSISTED_TREE` | `0x02000000` / `0x08000000` / `0x80000000` — the `OBSOLETE_*` bits | kernwin.hpp:3258-3274 for the bits, `pywraps/py_kernwin_choose.py:443-451` for the names (see §4.14) |
| `ida_kernwin.GCRF_*` (rows of `get_chooser_rows()`) | high bit `0x8000000000000000`; `HEADER` `\|0`, `SELECTION` `\|1`, `CURRENT` `\|2`, `ALL` `\|3` | kernwin.hpp:3402-3412 |
| `ida_kernwin.CHCOL_*` (column types) | `PLAIN 0x0`, `HEX 0x20000`, `DEC 0x30000`, `EA 0x40000`, `FNAME 0x50000`, `FORMAT 0xF0000`, `DEFHIDDEN 0x100000` (a separate bit, not part of the mask) | kernwin.hpp:3287-3312 |
| `ida_kernwin.DP_*` (`set_dock_pos()`'s `orient`) | `INSIDE 0x10`, `TAB 0x40`, `FLOATING 0x80` (also `LEFT 0x1`, `TOP 0x2`, `RIGHT 0x4`, `BOTTOM 0x8`, `BEFORE 0x20`, `SZHINT 0x100`) | kernwin.hpp:220-235 |
| `ida_kernwin.SETMENU_*` (`attach_action_to_menu()`) | `POSMASK 0x3`, `INS 0x0`, `APP 0x1`, `FIRST 0x2`, `ENSURE_SEP 0x8` | kernwin.hpp:137-142 |
| `ida_kernwin.AST_*` (`action_handler_t.update()`) | `ENABLE_ALWAYS 0`, `ENABLE_FOR_IDB 1`, `ENABLE_FOR_WIDGET 2`, `ENABLE 3`, `DISABLE_ALWAYS 4`, `DISABLE_FOR_IDB 5`, `DISABLE_FOR_WIDGET 6`, `DISABLE 7` | kernwin.hpp:3169-3188 (`AST_ENABLE_ALWAYS` is the plain `0`, which is what every handler here returns) |
| `ida_kernwin.BWN_DISASM` | `27` (not `1`, which is `BWN_IMPORTS`) | kernwin.hpp:2875 |
| `ida_idp.PLFM_386` / `PLFM_MIPS` / `PLFM_ARM` / `PLFM_PPC` | `0` / `12` / `13` / `15` (`9` is `PLFM_6800`) | idp.hpp:459-474 |
| `ida_dirtree.DIRTREE_*` / `direntry_t.BADIDX` | `LOCAL_TYPES 0`, `FUNCS 1`, `NAMES 2`, `IMPORTS 3`, `END 8`; `BADIDX = uval_t(-1)` = `0xFFFFFFFFFFFFFFFF` | dirtree.hpp:680-689, :52 |
| `ida_search.SEARCH_*` | `UP 0x000`, `DOWN 0x001`, `NEXT 0x002`, `CASE 0x004`, `REGEX 0x008`, `NOBRK 0x010`, `NOSHOW 0x020`, `IDENT 0x080`, `BRK 0x100` (there is **no** `SEARCH_UNICODE`; `0x008` is the regex flag) | search.hpp:20-32 |
| `ida_kernwin.chooser_item_attrs_t` | `cb` (size of the struct, 12), `flags` (`CHITEM_*`), `color` — a row's `attrs` field is this struct | kernwin.hpp:3352, `chooser_row_info_t` :3379-3385 |
| `ida_name.VNT_IDENT` / `UCDR_*` | `UCDR_STRLIT 0x1`, `UCDR_NAME 0x2`, `UCDR_MANGLED 0x4`, `UCDR_TYPE 0x8`; `VNT_IDENT = 0x6` (there is **no** `VNT_DEMANGLED`) | name.hpp:139-154 |

## 3. The version claims

| Claim in the code | Check | Verdict |
| --- | --- | --- |
| "IDA 9.0 removed `ida_struct`/`ida_enum`" | `git ls-tree` at 9.2, 9.4, 9.5: no `idapython/apidoc/ida_struct.py` or `ida_enum.py` | ✅ |
| "IDA 9.5 added `ida_xref.XREF_EXACT`" | absent in the 9.2 and 9.4 `xref.hpp`, present in 9.5 | ✅ |
| "9.2 switched to PySide6" | the 9.5 IDAPython ships a `PyQt5-shims/` directory (a compatibility layer) | ✅ (the shim exists *because* PySide6 is native) |
| "the 9.x `idc` structure wrappers are compatibility shims" | 9.5 `idc.add_struc()` is implemented in Python over `ida_typeinf` (idc.py:4130) | ✅ |
| "`add_struc_member()` returns `TERR_*` codes" | idc.py:4225-4226 "0 - ok, otherwise error code (one of typeinf.TERR_*)" | ✅ |
| "IDA 9.5 ships Qt 6.12" | not part of the SDK | ❓ removed from the comment |
| "9.3 `get_chooser_rows(GCRF_ALL)` may crash" | not part of the SDK (`GCRF_ALL` itself is documented, kernwin.hpp:3408) | ❓ kept as a defensive comment |
| "the report does not depend on the IDA version" | `test_ida_compat.TestTheSameParseAtEveryVersion` parses one binary at SDK 950, 900, 840 and 760: the dump, the summary, the warnings and the base classes are identical, and the JSON differs in `ida_version` only | ✅ |
| "9.x creates the structures with `tinfo_t`, 8.4 and older with `idc`" | the same test reads the backend the structures were created with: `typeinf` at 950 and 900, `legacy` at 840 and 760 | ✅ |

The version matrix of the third and fourth row is the model's, not a real IDA's:
the mock is one IDA 9.5 body with a version *number* and the two constants the
plugin reads (`IS_IDA_9_OR_LATER`, and the module `ida_struct`, which the 9.5
model does not have). What it proves is that the plugin's own decisions -- which
backend, which module -- produce the same report; it cannot prove that a real
8.4 answers those calls the way the mock's compatibility layer assumes.  That is
row 1.3 of `docs/real-ida-checks.md` (round 162).

## 4. What the comparison changed

1. **`ida_pro.IDA_SDK_VERSION`, not `ida_idaapi`.** `pro.h:36` defines the macro;
   the 9.5 export list has it in `ida_pro` only. The old code therefore never
   read the integer and always parsed the kernel version string.
   `ida_compat.get_sdk_version()` now asks `ida_pro` first, then `ida_idaapi`,
   then the string.
2. **`idc.add_struc()`'s two failure conventions.** The docstring promises `-1`
   (idc.py:4139, and `add_struc()` starts at :4130) but the implementation
   returns `BADADDR` (:4151). Both are
   treated as a failure now, and the documented `-1` index is passed.
3. **`add_struc_member()` arguments.** The offset is the documented `-1` ("add at
   the end"), and for an `FF_0OFF` member the `typeid` argument is the offset
   *base* — `0`, not `-1` ("the stored value is the target", which is what
   `REF_OFF32` with `refinfo_t::init()`'s default base of 0 means).
4. **`find_udm()` only promises the index.** `get_member_by_name()` now looks the
   index up in `get_udt_details()` and returns a copy, instead of returning the
   search key and hoping the kernel filled it in (it also removes any doubt about
   a member that outlives its `udt_type_data_t`).
5. **`ida_bytes.BADADDR` does not exist.** The byte-wise string fallback compared
   against it, which raises `AttributeError` on the first non-zero byte in a real
   IDA — i.e. every class name that needed the fallback was lost. It compares
   against `ida_idaapi.BADADDR` now.
6. **The mock dropped the value representation.** `set_named_type()` saved a
   member's name/offset/size/type but not `udm_t.repr`, so the
   `FRB_OFFSET`/`REF_OFF64|REFINFO_RVAOFF` that `build_val_repr()` produces was
   never observable. The mock now keeps it, and the tests assert the exact
   combination the official example uses.

All six are covered by `tests/test_ida_9_5_api.py` (21 tests).

Round 60 compared the *port tool* (rounds 55-59) against the same headers and
found four more (they are covered by `tests/test_port.py` and
`tests/test_apidocs.py`, not by the 15 above):

7. **The mock carried the pre-9.0 `SN_*` numbering.** `SN_NOCHECK` was `0x02`,
   `SN_FORCE` `0x04`, `SN_NOWARN` `0x01`, and it offered `SN_NON_PERSISTENT` and
   `SN_AUTO_OK`, which 9.5 does not define. The flags are the real ones now
   (name.hpp:56-86) and a test pins them, so a name flag the plugin passes can be
   compared with the header.
8. **`SN_NOCHECK` had no meaning in the mock.** The header says it *replaces*
   invalid characters with `_` (name.hpp:57) and that without it `set_name()`
   *fails* (`SN_CHECK`, name.hpp:56). The mock now does both, over a modelled
   `ida.cfg` character set, and that is what exposed the next one.
9. **A name the receiving database cannot keep was written anyway.** With the
   mock following the header, `Dog::operator=` (a name a port file may well hold
   -- an operator that a previous round refused to *compose*) came back as
   `Dog::operator_`: a wrong name, silently. The port now asks
   `ida_name.is_ident()` -- the database's own `ida.cfg` -- before it writes, and
   a name that would come back changed is not written at all: it is counted
   (`could not be named here`) and the first one is named in a warning with its
   address. See §6.
10. **`FUNC_LIB` went through a deprecated pair.** `func_t.flags |= …` +
   `update_func()` is what 9.5 deprecates (funcs.hpp:326/413); the plugin now
   uses `get_func_flags()` + `set_func_flags()` (funcs.hpp:884/917) in the port
   and in `method_classifier`, and a test refuses `ida_funcs.update_func` and
   `.flags |=` in any plugin source. A refused `set_func_flags()` is counted
   (`refused by IDA`) and said once, instead of being dropped -- in *both*
   places since round 97: the answer is `\return success` (funcs.hpp:915), the
   classifier read it and threw it away (one line per refusal, five then a
   count, the port file's rule).

The audit of that round itself (a second pass over the same headers) added two:

11. **The mock's `FUNC_*` set was partly wrong.** `FUNC_LUMINA` was `0x8000`
   (that bit is `FUNC_TAIL`; the real `FUNC_LUMINA` is `0x10000`), `FUNC_STATIC`
   does not exist in 9.5 (`FUNC_STATICDEF` does), and 13 documented flags were
   missing. The mock now carries all 22 of funcs.hpp:112-153 and a test pins the
   three the plugin reads (`FUNC_LIB`, `FUNC_THUNK`, `FUNC_LUMINA`) and the name
   of the static flag.
12. **A warning was lost when another refusal shared its counter.** The line that
   explains a name this database cannot keep hung on "the counter is 1", but the
   counter is also incremented by the *other* kind of refusal (a name the tool
   may not compose). A run that met the composition first never printed the
   explanation. The line now has its own "said once" flag, and a test builds a
   plan with one of each kind to prove the second is still said.

The audit of *that* audit (a third pass, over the headers the first two had not
opened -- `bytes.hpp`, `kernwin.hpp`, `typeinf.hpp`, `dirtree.hpp`, `xref.hpp`,
`nalt.hpp`) added four more, all in the model rather than in the plugin:

13. **The `ida_kernwin`, `ida_idp` and `ida_dirtree` numbers were invented.**
    Comparing every integer constant the mock defines against `#define`,
    `const` and `enum` in the headers found 31 that disagreed (round 62, when
    the reader only looked at the `*.hpp` files and at literal values):
    `CH_MULTI 0x1` vs `0x4`, `CH_ATTRS 0x2` vs `0x20`, `CHCOL_EA 1` vs
    `0x40000`, `GCRF_ALL 0x8` vs `0x8000000000000003`, `DP_TAB 0x2` vs `0x40`,
    `SETMENU_FIRST 0x10` vs `0x2`, `AST_ENABLE 1` vs `3`, `BWN_DISASM 1` vs
    `27`, `PLFM_ARM 9` vs `13`, `PLFM_MIPS 6` vs `12`, `PLFM_PPC 4` vs `15`,
    `DIRTREE_LOCAL_TYPES 3` vs `0`, `BADIDX` 32-bit vs `uval_t(-1)`, and the
    `Choose` class repeating them. All are the documented values now (§2) and
    five tests pin them. One of them had also been *encoded in a test*:
    `test_rtti` expected the unsupported-platform warning to print `0x6`, which
    is `PLFM_PDP`; with the real `PLFM_MIPS` it prints `0xc`.
14. **`api_contents.brief` is not the whole Python surface.** In the headers
    `CH_HAS_DIRTREE`, `CH_TM_FULL_TREE` and `CH_NON_PERSISTED_TREE` exist only
    as `OBSOLETE_*`, and the brief lists none of the six names -- but
    `pywraps/py_kernwin_choose.py:443-451` re-exports them under the historical
    names, so `ida_kernwin.CH_HAS_DIRTREE` *does* answer at runtime. The same
    file maps `CHCOL_INODENAME` onto `OBSOLETE_CHCOL_INODENAME`. `mc_tree`'s
    `_kernwin_flag()` tries both spellings, which is what makes the *name*
    reachable; what makes the tree appear in 9.5 is the overridden
    `OnGetDirTree()` -- see §4.23. The mock now models the alias rather than a
    name that never existed.
15. **Three names the model invented are not IDA API at all.**
    `ida_name.VNT_DEMANGLED` (9.5 has `VNT_IDENT = UCDR_NAME|UCDR_MANGLED`),
    `ida_typeinf.NTF_MAKE_UNIQUE` / `NTF_NO_DUP` (in no header) and
    `ida_kernwin.Form.EXECUTE_RESULT` (`Form.Execute()` just answers `1` for OK
    and `0` for cancel -- `pywraps/py_kernwin_askform.py:1228-1240`). The first
    two are gone; the mock's knob is `Form.MOCK_EXECUTE_RESULT` now, so it
    cannot be mistaken for SDK API, and a test refuses all three names.
16. **The model's "data references only" test was a dead branch.** `XREF_EXACT`
    is `0x20` (xref.hpp:217) and `XREF_DATA` is `0x02` (xref.hpp:211); the mock
    tested `flags & XREF_DATA and not flags & 0x1F`, which can never be true --
    `XREF_DATA` is inside `0x1F`. So the model handed code references to
    `utils.get_data_refs_to()` too, and a plugin that filtered wrongly would
    have looked right. `XREF_EXACT` is not a *type* flag (xref/types are
    `XREF_NOFLOW|DATA|CODE|EA|TID`, xref.hpp:209-218), so the test is
    `(flags & type_mask) == XREF_DATA` now, and a new test builds an image with
    one `dr_R` and one `fl_CF` reference and checks that only the first comes
    back from `get_data_refs_to()`.

The next pass turned the check around and asked it of the *model* (round 63): 566
names, 59 not in the SDK, four more fictions and one real lookup bug.

17. **The model still had four names IDA does not have.** `ida_typeinf.BT_UNION`
    (there is only `BTF_UNION`), `ida_search.SEARCH_UNICODE` (`0x008` is
    `SEARCH_REGEX` in 9.5, search.hpp:26), `ida_kernwin.row_attrs_t` (the struct
    is `chooser_item_attrs_t`, kernwin.hpp:3352, with `cb`/`flags`/`color`) and
    `ida_kernwin.Choose.GetSelectedItems` (the chooser has `Show`, `Refresh`,
    `Select`, `GetWidget`, … — not this). None was used by the plugin, so nothing
    behaved differently; all four are gone, and `test_apidocs` refuses them.
    `SEARCH_IDENT` was also `0x010` — that is `SEARCH_NOBRK`; the real bit is
    `0x080`.
18. **The model had no `validate_name()`, only a predicate of its own.** The SDK
    has `validate_name(qstring *name, nametype_t type, int flags=SN_NOCHECK)`
    (name.hpp:167) whose Python wrapper returns the *validated* string or `None`
    (`pywraps/py_name.hpp:48-56`). The model's invented `is_valid_name()` is now
    the internal `_is_valid_name()`, and `validate_name()` is modelled with the
    documented wrapper contract (a name with a space comes back with `_` under
    the default flags, and is `None` with `SN_CHECK`).
19. **The last-resort version lookup asked the wrong module.** `qtutils` falls
    back to a direct lookup when `ida_compat` cannot be imported — and read
    ``ida_idaapi.IDA_SDK_VERSION``, which no IDA exports (§4.1), so in that
    situation the Qt binding was *always* chosen for "version 0" (PyQt5 first).
    It tries `ida_pro` first now, and a test proves the difference (`ida_pro`
    950 + `ida_idaapi` 0 answers 950).

Round 64 walked the other axis: not "does this name exist" but "does the 9.5
header discourage using it". Every function the plugin calls was looked up in
`src/include/*.hpp` and its documentation comment searched for a deprecation
note. 12 of the 84 came back, five of them real.

20. **The segment lookups went through a deprecated quartet.** `getseg()`
    (segment.hpp:989), `getnseg()` (:1038), `get_segm_by_name()` (:1115) and
    `get_segm_class()` (:1611) are all `IDA_DEPRECATED` in 9.5 -- they hand out
    a `segment_t *` whose lifetime is the caller's problem, and the comment of
    `getnseg()` adds "Obsoleted because it can slow down the debugger". The
    plugin used all four in `pci_utils` (8 call sites: the pointer width of an
    offset, the end of a vftable, `.text`/`.data`/`.rdata`, the bitness of
    segment 0, and the class-based fallback of the search area). They are now
    read through `get_segment_info()`, `get_segment_info_by_num()` and
    `get_segment_ea_by_name()`, and what the plugin keeps is a small
    `segment_view` value (range, bitness, name, class, header flag) instead of
    the pointer. The deprecated four stay as the fallback for older IDAs, and a
    test asks every question both ways and compares the answers.
21. **One function enumeration went through another.** `getn_func()`
    (funcs.hpp:343) is deprecated for the same reason; `get_func_colors` used it
    twice to find a library function and a user function for the colour
    comparison, and read `.flags` off the `func_t *`. It now asks
    `get_func_ea_by_num()` (:865) and `get_func_flags()` (:884) -- the address
    form, exactly what §4.10 did for `FUNC_LIB`. `get_func_color()` takes the
    address instead of the object. `get_func_qty()` (:348) is **not**
    deprecated and stays.
22. **The annotator used the pair the port had already left.** Round 56 moved
    `pci_port` to `get_func_cmt_ea`/`set_func_cmt_ea` and kept the `func_t *`
    forms as the fallback; `pci_annotate` kept calling `get_func_cmt(func, …)`/
    `set_func_cmt(func, …)`, which 9.5 deprecates (:390/:401, "Use
    get_func_cmt_ea() for safer access"). Both modules now share
    `ida_compat.get_func_comment()`/`set_func_comment()`, so the choice is made
    once, and a test spies on both calls to prove which one the annotator uses.
    The model was wrong about the pair as well: its `get_func_cmt_ea(…)`/
    `set_func_cmt_ea(…)` accepted an address that is not in a function (`""` and
    `True`); the header says "any address in a function chunk" (:955-966), so
    the model answers `""`/`False` now.

The deliberate non-change: `ida_funcs.get_func()` is deprecated too (:326) and
stays, for the twelve "is there a function at this address" questions
(a `func_t *` that is only dereferenced inside the same call is not the problem
the deprecation describes, and `get_func_start()` would have to be checked for
the same address range). It is listed in §7.

Round 65 finished two loose ends of the rounds before it, and found that one of
them was a wrong *explanation* rather than a wrong call.

23. **The Method Classifier's tree flags are inert in 9.5, and the comment said
    otherwise.** `TREE_FLAGS` passes `CH_HAS_DIRTREE | CH_TM_FULL_TREE |
    CH_NON_PERSISTED_TREE | CH_RENAME_IS_EDIT`, and the comment claimed the
    flags are "passed so that the tree shows up on old and new IDA versions
    alike". The first three are `OBSOLETE_CH_HAS_DIRTREE` (`0x02000000`,
    kernwin.hpp:3258), `OBSOLETE_CH_TM_FULL_TREE` (`0x08000000`, :3261) and
    `OBSOLETE_CH_NON_PERSISTED_TREE` (`0x80000000`, :3274), all marked
    "Deprecated"; the last one, `CH_RENAME_IS_EDIT` (`0x00040000`, :3251), is
    the only live bit of the four. What a 9.5 chooser reads is the *callback*:
    the SWIG wrapper walks a table of `On*` methods
    (`pywraps/py_kernwin_choose.hpp:280-306`) and, for each one the Python
    object overrides, sets a feature bit and ORs the matching flag into the
    chooser's own flags (`:313-321`) -- `OnGetDirTree`/`OnIndexToInode` give
    `CFEAT_GETDIRTREE`/`CFEAT_INDEX2INODE` (`:302-303`, enum at `:15-34`) plus
    `OBSOLETE_CH_HAS_DIRTREE`, which the plugin had already passed. So the tree
    works because `mc_tree_t` overrides those two callbacks (and would work
    with `TREE_FLAGS` set to 0), while on 7.x/8.x the bits were the mechanism --
    which is why they are still passed. Nothing behaves differently; the
    docstrings that said the flags do the work now say what does, and three
    tests pin it: the four bits of `TREE_FLAGS`, the fact that the obsolete
    three collide with no live `CH_*` bit (a collision would be a real bug),
    and a bare chooser that gets `OBSOLETE_CH_HAS_DIRTREE` without ever asking
    for it. The model grew the same table (`Choose.mock_features`, the two
    mandatory callbacks `OnGetSize`/`OnGetLine` required as the wrapper
    requires them at `:289-290`/`:327`, and two flags it was missing,
    `CH_CAN_REFRESH`/`CH_HAS_DIFF`), so the mechanism is testable instead of
    described.
24. **`value_repr_t::set_vtype` does exist -- the name had been looked for in
    the wrong place.** An earlier round could not find `vtype`/`set_vtype` in
    `typeinf.hpp` and left the question open; the member is there:
    `uint64 get_vtype() const` (typeinf.hpp:5422) and `void set_vtype(uint64 vt)`
    (:5423), inside `value_repr_t`, exactly as §1 has been citing it. The §1
    row now names the right line.
25. **Twenty citations pointed at the wrong line (round 66).** The citations
    were re-read against the SDK by `tools/sdk_check.py citations`, whose one
    hard rule is that the cited line must not be blank and must not be a lone
    `{`/`}` -- a citation that lands on one is off by N with no judgement
    needed. That rule alone found five, and reading the remaining 127 "worth a
    look" rows found the rest (`citations` no longer prints that list: the word
    comparison that produced it was replaced by one that asks what the cited
    line *is*, §4.32). The corrected ones, and what had gone wrong:

    | Cited | Now (9.5) | What had been wrong |
    | --- | --- | --- |
    | `chooser_item_attrs_t` | kernwin.hpp:3352-3367 | twelve lines too early, in the comment above `chooser_row_info_t` |
    | `find_udm` | typeinf.hpp:3725 | in the doc comment above the overload (`:3772` is the offset one) |
    | `is_uname` | name.hpp:241 | two lines early; `is_ident()` is :233 |
    | `dirtree_id_t` | dirtree.hpp:678-689 | three lines early, on the comment line above the enum |
    | `get_segment_info` / `get_segment_info_by_num` / `get_segment_ea_by_name` | segment.hpp:1012 / :1048 / :1122 | each off by a few lines (`get_segment_ea` is :1028) |
    | `get_segm_class` | segment.hpp:1611 | cited 1160, which is inside `set_segm_start()`'s documentation |
    | `segment_info_t::get_sclass` | segment.hpp:203 | three lines late |
    | the `\deprecated` note of `set_func_cmt` | funcs.hpp:401 | cited the declaration (:403) instead of the note |
    | `idc.add_struc` | idc.py:4130 (start), :4139 (the `-1`), :4151 (the `BADADDR` return) | one line was cited for three different facts |
    | `add_struc_member`'s return codes | idc.py:4225-4226 | cited a blank line |
    | `vmsg` | kernwin.hpp:7751-7759 | four lines early |
    | `REF_OFF8` … `REF_OFF64` | nalt.hpp:1001-1011 | the range stopped one line short of `REF_OFF64` |
    | `enum etf_flag_t` | typeinf.hpp:2981-2996 | cited a comment line inside the enum instead of its start |
    | the chooser callback table | py_kernwin_choose.hpp:280-306 and :313-321 | the ranges were too wide (:280-320 as one range) |

    One correction of that round was itself wrong: the two mandatory rows
    (`OnGetSize`/`OnGetLine`) were moved two lines down, but they are at
    **:289-290** (`S_ON_INIT` is :288). The same table was read again in round
    68 -- `py_kernwin_choose.hpp:291` is `S_ON_GET_ICON`, which is how it
    surfaced -- and reverted. A citation that is *nearly* right is exactly the
    kind the checker cannot see: the line exists and is not blank.

    Both directions were covered: a wrong line in the plugin's own comments
    (`pci_utils.py`, `mc_tree.py`, `ida_compat.py`), in the mock
    (`ida_kernwin.py`, `ida_name.py`, `ida_dirtree.py`, `ida_segment.py`,
    `ida_typeinf.py`) and in the tests (`test_search_area.py`,
    `test_apidocs.py`, `test_ida_9_5_api.py`) is the same kind of error and was
    fixed the same way.

26. **Two model values were wrong, and only the SDK could say so (round 66).**
    `tools/sdk_check.py constants` compares every integer the mock defines with
    the headers. It first had to be taught to read a C constant at all: the
    9.5 headers write their numbers as `#define`, as `enum` members (some
    implicit), as `const type_t X = 0x07;` lines and as `#define X Y` aliases
    of each other, in `*.hpp` **and** in `pro.h` (`.h`). With that, 237 of the
    model's 245 constants are compared -- and two were wrong:

    * `PLUGIN_MULTI/FIX/PROC` were `0x1/0x4/0x8`; the SDK has
      `0x100/0x80/0x40` (loader.hpp:621-624, `py_idaapi.py:335-342`). The
      plugin only compares `PLUGIN_MULTI` with `PLUGIN_DRAW`, so nothing in the
      suite could have noticed -- a test can only be as right as its model.
    * `BTF_INT` was `BT_INT32 | BTMT_SIGNED` (`0x14`, which is `BTF_INT32`); the
      header has `BTF_INT = BT_INT | BTMT_UNKSIGN` (typeinf.hpp:168-169, :410),
      i.e. `0x07`. Nothing creates an `int` tinfo through the model, so this
      was dead weight rather than a wrong result -- but it is the kind of value
      that becomes a wrong result the day a test needs it.

    The mock also carried a `BT_STRUCT` that no header has (`BT_COMPLEX` is
    the name); it is gone. The model's remaining 8 uncompared constants have no
    integer form in the SDK (`BADADDR = ea_t(-1)`, `BADIDX = uval_t(-1)`) or are
    the model's own (`KIND_*`, `MOCK_EXECUTE_RESULT`, `WAIT_CALLS`).

27. **The model was more permissive than IDA (round 67).** `surface` and
    `constants` check that the *names* and *values* of the model are the SDK's;
    nothing checked its *signatures*, which is the direction that lets a test
    pass and the plugin fail in the kernel. `tools/sdk_check.py signatures`
    does now, against the Python signatures in `apidoc/` (227 of the model's
    242 callables have no documented signature at all -- the `apidoc` is a
    subset of the surface -- so the check is a net, not a proof). What it and
    the reading of the documented ones found:

    | The model had | The SDK has | Why it mattered |
    | --- | --- | --- |
    | `ask_file(save, default_name="", filters="", caption="")` | `ask_file(for_saving, defval, prompt)` -- **three required** | a one- or two-argument call passed the model and is a `TypeError` in IDA |
    | `set_dock_pos(widget, dock_to, position, size=0, x=0, y=0)` | `set_dock_pos(src_ctrl, dest_ctrl, orient, left=0, top=0, right=0, bottom=0)` (kernwin.hpp:5495) | `size`/`x`/`y` do not exist (a call using them is accepted by the model, rejected by IDA) and the real `left`/`top`/`right`/`bottom` were missing |
    | `get_bytes(ea, size, **kwargs)` | `get_bytes(ea, size, gmb_flags=GMB_READALL)` (bytes.hpp:707) | the `GMB_*` argument was not accepted, and `GMB_READALL` did not exist in the model at all |
    | `get_strlit_contents(ea, length, strtype, **kwargs)` | `(ea, len, type, flags=0)` | a fourth *positional* argument (legal in IDA) was a `TypeError` here |
    | `del_items(ea, flags, nbytes, **kwargs)` | `del_items(ea, flags, nbytes, may_destroy)` (bytes.hpp:813) | same, for the fourth argument |
    | `msg(text)` / `warning(text)` / `ask_yn(default, format)` | `msg(message)` / `warning(message)` / `ask_yn(deflt, prompt)` | a keyword call is what a reader writes first |
    | `free_custom_icon(icon)`, `load_custom_icon(data, format, path)` | `free_custom_icon(icon_id)`, `load_custom_icon(file_name, data, format)` | the *order* of `load_custom_icon`'s first two arguments was different, which would silently swap a path and a buffer |
    | `tinfo_t.add_udm(self, udm, etf_flags=0)` | two overloads: `(udm, etf_flags=0, times=1, idx=-1)` and `(name, type, offset=0, etf_flags=0, times=1, idx=-1)` (apidoc/ida_typeinf.py:298-299) | the second overload was missing and neither `times` ("how many times to add the new member") nor `idx` was honoured |
    | `tinfo_t.create_udt(udt, btf=BTF_STRUCT, **kwargs)`, `create_ptr(obj, **kwargs)` | both arguments required, no keyword soup (typeinf.hpp:4028) | the model invented a default the kernel does not have |

    The suite passes with the stricter model, so no test had been leaning on the
    extra room -- and `tests/test_apidocs.py` now pins each of the rows above,
    in the direction the SDK documents. `tools/sdk_check.py signatures` joins the
    other four checks, and `tests/test_sdk_check.py` covers its reader.

28. **The audit was not covering what it said it covered (round 68).** The
    first line of this document promises "each IDAPython call ... the plugin
    relies on", and nothing checked that. `tools/sdk_check.py coverage` does
    now: it lists every `ida_xxx.name` the plugin calls (75, the plugin's own
    `ida_compat.*` excluded) and looks for the name in `docs/`. **24 were named
    nowhere** -- `ida_auto.auto_wait`, `ida_idaapi.require`,
    `ida_bytes.get_byte`, the byte readers and flag predicates (`get_full_flags`,
    `get_word`, `get_dword`, `get_qword`, `is_code`, `is_dword`, `is_qword`), the
    whole action-registration group (`action_desc_t`, `register_action`,
    `unregister_action`, `attach_action_to_menu`, `detach_action_from_menu`,
    `attach_action_to_popup`), `get_screen_ea`, `get_kernel_version`,
    `chooser_row_info_vec_t`, `inf_get_filetype`, `get_file_type_name`,
    `get_imagebase`, `get_input_file_path`, `get_segm_qty` and
    `ptr_type_data_t`. The first run said 22, because the check accepted a
    *fragment* as a mention (`is_code` was "named" by `is_code_ea`, `require` by
    "requires", `get_byte` by `get_bytes`); with whole-name matching it is 24.
    All 24 are §1 rows now, each with the declaration and the line that
    documents it; reading them found nothing wrong in the plugin, which is the
    duller half of a result but a result.
    `tests/test_sdk_check.py` calls `check_coverage` and fails if a call is ever
    added without a line in this document.

    Two things came out of that reading:

    * `get_chooser_rows(cri, caption, what)` -- `\param what` is "**Either one
      of the GCRF_ flags, or a row index**" (kernwin.hpp:7458), so the plugin's
      first call with `0` is *row index 0*, the cheap "does this chooser have
      rows" probe the comment describes, not a flag. The model ignored the
      parameter (it was even named `flags`), so "row 0" and `GCRF_ALL` were the
      same call there and the plugin's two-call idiom could not be tested; the
      model now tells them apart by `GCRF_HIGH_BIT` and has SELECTION/CURRENT
      return nothing (no selection state is modelled). Whether the kernel
      *appends* to `out` or replaces it is undocumented -- §7.
    * `ptr_type_data_t.taptr_bits` is documented as "TAH bits"
      (typeinf.hpp:4788) and `TAPTR_PTR32` is `0x0020` inside `TAH_ALL 0x7FF0`
      (:582, :601), so the constant and the field belong together; that was
      worth checking, because a name from the wrong attribute family would have
      been silently ignored by the type system.

29. **Eight deprecation notes, and what the eighth one cost (round 69).**
    Since round 66 `calls` has printed "8 of the called functions carry a
    deprecation note", and the number was unhelpful in a specific way: **seven of
    the eight only appear in the branch the plugin takes when the running IDA
    does not have the documented replacement.** The audit was counting names in
    the source, not calls on 9.5. It says which now:

    ```
    calls: 8 of the 75 called functions carry a deprecation note
           (8 only in fallbacks for older IDAs, 0 reached on this SDK):
    ```

    (The denominator read 91 until round 75, when the 16 calls into this
    repository's own `ida_compat` stopped being counted as IDAPython calls --
    §4.35. The eight, and the analysis, are unchanged.)

    | Deprecated call | Header | Where it survives | Verdict |
    | --- | --- | --- | --- |
    | `ida_funcs.get_func` | funcs.hpp:326, "use `get_func_start()` or `get_func_entry_info()`" | `ida_compat.func_start()` (ida_compat.py:487) and the two comment helpers (ida_compat.py:389, ida_compat.py:404) | **fallback** -- 9.5 takes `get_func_start()` (:822); round 69 moved the last 13 call sites onto the helper, because every one of them only ever wanted `func_t.start_ea` or to know whether there is a function at the address |
    | `ida_funcs.get_func_cmt` | funcs.hpp:392 | `ida_compat.get_func_comment` (ida_compat.py:390) | **fallback** -- `get_func_cmt_ea()` (:958) when it exists |
    | `ida_funcs.set_func_cmt` | funcs.hpp:403 | `ida_compat.set_func_comment` (ida_compat.py:405) | **fallback** -- `set_func_cmt_ea()` (:968) |
    | `ida_funcs.getn_func` | funcs.hpp:343 | `get_func_colors.get_func_ea` (get_func_colors.py:62) | **fallback** -- `get_func_ea_by_num()` (:865) |
    | `ida_segment.getseg` | segment.hpp:989 | `pci_utils.get_segment_at` (pci_utils.py:91) | **fallback** -- `get_segment_info()` (:1012) |
    | `ida_segment.getnseg` | segment.hpp:1038 | `pci_utils.get_segment_by_num` (pci_utils.py:101) | **fallback** -- `get_segment_info_by_num()` (:1048) |
    | `ida_segment.get_segm_by_name` | segment.hpp:1115 | `pci_utils.get_segment_by_name` (pci_utils.py:111) | **fallback** -- `get_segment_ea_by_name()` (:1122) |
    | `ida_segment.get_segm_class` | segment.hpp:1611 | `pci_utils._view_from_segment` (pci_utils.py:81) | **fallback** -- `get_segment_info()` + `segment_info_t::get_sclass()`; reached only from the three fallbacks above |

    The verdicts come from a syntax-tree walk (`tools/sdk_check.py`,
    `_FallbackWalk`), and it errs towards *reached*: a call is a fallback only
    when it is the `else` of a guard the walk can read (`hasattr(...)`, a helper
    that is nothing but one, or `name is not None` for
    `name = getattr(module, "x", None)`), or sits after such a guard whose
    branch always leaves the block, or lives in a helper that only the fallbacks
    call. Anything else -- a truth test on an option, a comparison of two values
    -- stays "reached", because mistaking a live call for a fallback is the
    mistake that makes an audit lie. `tests/test_sdk_check.py` pins both
    directions: the guard idioms, an unguarded call, and the eight names of this
    tree.

    **Why move `get_func` at all.** The deprecation is about pointer lifetime
    (`funcs.hpp:807-808`: "These functions use ea_t instead of func_t pointers,
    avoiding pointer-lifetime issues"), and this plugin holds a `func_t` only
    across one statement, so it was never going to be the victim of that. The
    reason to move is duller and better: `get_func()` is the only one of the
    eight that still runs on 9.5, and "every deprecated call is a fallback" is a
    sentence a maintainer can check, while "the seven that do not run are
    fallbacks" invites the reader to assume the eighth does not either. The
    helper returns exactly what the call sites used, `BADADDR` included
    (`get_func_start()` "returns the owning function's start address" for a tail
    chunk, :818, and `BADADDR` when there is none, :820 -- what
    `get_func(ea)->start_ea` gave), and
    `ida_compat.func_start` keeps the pointer form for IDAs that have no address
    form.

    **A second model hole of the round-68 shape.** `tests/mock_ida/ida_funcs.py`
    also ignored an argument: `add_func(ea, end)` stored a 16 byte function
    whatever `end` said. The header is explicit -- "if the function end address
    is BADADDR, then IDA will try to determine the function bounds"
    (funcs.hpp:1783-1784, `add_func(ea_t ea1, ea_t ea2=BADADDR)` at :1789) -- so
    an explicit end is half of the call's meaning. No plugin call site passes
    one, which is why nothing failed; a test could not build a function longer
    than 16 bytes, and the new `func_start` test wanted one. The model now uses
    the end it is given and keeps a 16 byte guess for `BADADDR`.

30. **The parameters the model never reads (round 70).** `signatures` compares
    how many arguments a model function *accepts*; nothing compared what it
    *does* with them. Rounds 68 and 69 found two cases by accident --
    `get_chooser_rows(what)` (§4.28) and `add_func(end)` (§4.29) -- so this round
    swept the model: **67 parameters in 40 functions are declared and never
    read** (`sdk_check.py arguments`, the seventh check; it was 66 in 39 until
    round 77 made `ida_name.get_name` accept the `gtn_flags` IDA accepts, §4.37). A parameter may still
    be ignored, but the decision goes in the table below, and a test fails if
    one is added without a line there.

    Five of the parameters the sweep found were **bugs**, in three functions.
    They are fixed, so they are not on the list any more:

    | Was | Header | What the model did | Now |
    | --- | --- | --- | --- |
    | `tinfo_t.create_array(obj, nelems)` | typeinf.hpp:4003, defined :5975-5981 | zeroed the size whatever `nelems` was, so an array of 3 four-byte ints had the same size as an array of unknown length | `size_bits = elements * nelems`; `0` stays "unknown" |
    | `tinfo_t.rename_type(name)` | typeinf.hpp:3453 | answered `True` and dropped the name | renames in the store and returns a `tinfo_code_t` (`TERR_OK`, `TERR_BAD_NAME`, `TERR_BAD_TYPE`), not a bool |
    | `prev_head(ea, minea)` / `next_head(ea, maxea)` / `next_that(ea, maxea, testf)` | bytes.hpp:165/:173/:121 | walked past the bound: a scan that was told where to stop did not stop | `minea` is *included* in the range (:162), `maxea` is *not* (:116, :170) |

    The 39 that stay fall into two kinds, and the verdict column says which:

    * **the model has no layer for it** -- a window, a toolbar, an analyser, a
      working directory. Nothing a test could depend on, so the parameter is
      accepted and dropped;
    * **a flag that selects between two IDA behaviours the model does not
      have** -- one type library instead of several, C strings instead of
      Unicode, structs instead of unions. Those are `blind spot` where a test
      *could* be misled (and the sentence says what it would miss), `harmless`
      where the plugin's own call cannot be affected.

    The two `blind spot` rows that are plain stubs deserve naming: `parse_decls()`
    and `idc.set_member_type()` answer "success" without doing anything. Neither
    is called by the plugin or by a test today; if one starts being called, the
    test will pass for the wrong reason, which is why they are written down
    instead of being quietly accepted.

    | Function (parameters the model never reads) | Why | Verdict |
    | --- | --- | --- |
    | `ida_auto.auto_mark_range(start, end, queuetype)` | The model has no analyser: its "analysis" is the fixture image it was built from, and nothing re-runs it. | harmless -- no test can observe it |
    | `ida_idaapi.plugin_t.run(arg)` | The plugin object of the model only carries the attributes the entry point reads. | harmless |
    | `ida_idaapi.plugmod_t.run(arg)` | Same, for `plugmod_t`. | harmless |
    | `ida_kernwin.set_dock_pos(left, top, right, bottom)` | The pixel adjustments of a docked widget; the model records `(src, dest, orient)` for tests to read. | harmless |
    | `ida_kernwin.load_custom_icon(file_name, data, format)` | Every icon gets the same handle; nothing in the plugin reads the icon's source. | harmless |
    | `ida_kernwin.free_custom_icon(icon_id)` | There is no icon table to free from. | harmless |
    | `ida_kernwin.create_toolbar(hotkey)` | The model keeps `name -> label`; a hotkey is a GUI detail. | harmless |
    | `ida_kernwin.delete_toolbar(name)` | The model's toolbar test reads `TOOLBARS`, and the plugin's teardown asserts nothing about it. | harmless |
    | `ida_kernwin.open_navband_window(ea, zoom)` | There is no navband in the model, and the plugin opens one only for effect (`qtutils.py:249`). | harmless |
    | `ida_kernwin.ask_file(for_saving, defval, prompt)` | The answer is set by the test (`ASK_FILE_ANSWER`), so the question -- save or open, which name, which title, which filter -- is not modelled. | harmless for the plugin's paths, because a test can read the three arguments instead of the answer (`test_port.TestTheMenu`, `test_report.TestReport`, round 79): a test that only looked at the answer could not tell a save dialog from an open one |
    | `ida_kernwin.ask_yn(deflt)` | The answer comes from `ASK_YN_ANSWER`; the default is not what decides. | harmless |
    | `ida_kernwin.action_handler_t.activate(ctx)` | The model's handlers are the plugin's own subclasses; the base method is a stub. | harmless |
    | `ida_kernwin.action_handler_t.update(ctx)` | Same as `activate`. | harmless |
    | `ida_kernwin.attach_action_to_menu(flags)` | `SETMENU_APP` versus `SETMENU_FIRST` moves the item; the model records that the action was attached, not where. | harmless -- the plugin only needs the attachment |
    | `ida_kernwin.attach_action_to_popup(flags)` | Same, for the context menu. | harmless |
    | `ida_kernwin.Choose.__init__(popup_names)` | The model's choosers are initialised by the plugin's subclass. | harmless |
    | `ida_kernwin.Choose.Show(modal)` | The model runs `OnGetSize`/`OnGetLine` directly instead of opening a dialog. | harmless |
    | `ida_kernwin._MOCK_Radio.selected(value)` | The SDK's own setter ignores its argument: writing a radio item *selects* it (py_kernwin_askform.py:387-393). The model has to ignore it too, or the dialog's `alldata.selected = False` would be an answer the SDK has no room for (§99, round 154). | harmless -- the model is more faithful for it |
    | `ida_dirtree.dirspec_t.rename_inode(inode, newname)` | The plugin's own `dirspec_t` (`mc_tree.py:98`) overrides it; the mock base answers `True`. | harmless |
    | `ida_dirtree._StdDirtree.chdir(path)` | This fake keeps folders in `self.folders` and finds them by `_path()`, so no working directory is needed. | harmless inside the fake; a test of `chdir()` itself would be blind |
    | `ida_dirtree._StdDirtree.link(inode)` | Same fake: an entry's folder comes from `_path()`, not from `cwd`. | harmless inside the fake |
    | `ida_bytes.get_bytes(gmb_flags)` | The fixture image is fully readable, so `GMB_READALL`'s "`None` if not all bytes could be read" cannot happen here. | blind spot for the failure mode; every caller checks the length it got back |
    | `ida_bytes.get_strlit_contents(type, flags)` | The fixtures hold C strings; `STRTYPE_C_16`/`STRTYPE_C_32` are not modelled. | harmless for `STRTYPE_C`, blind for anything else |
    | `ida_bytes.create_struct(use_offsets)` | The model applies a struct by tid and never walks its members. | harmless |
    | `ida_bytes.del_items(may_destroy)` | The model has one way of deleting items. | harmless |
    | `ida_name.validate_name(type)` | `VNT_*` says which name space is meant; the model has one. | harmless |
    | `ida_name.get_name(gtn_flags)` | `GN_*` selects a demangled name or a visible one; the model holds one name per address and the plugin reads it as it is. | harmless -- the default is `0`, and `idc.get_name`'s own default is `0` too |
    | `ida_name.demangle_name(disable_mask, demangle)` | The mini demangler always does the full job, and the plugin passes `0` (`DQT_FULL`). | harmless for the plugin's call; a `DQT_COMPILER` caller would get the wrong answer |
    | `ida_name.get_name_ea(from, name)` | `from` is "linear address where the name is used ... #BADADDR means that local names won't be consulted" (name.hpp:283-285), and the model's name table is one and global: it has no local labels, which is why the port tool asks with `BADADDR` (round 269). | harmless -- and the port tool is the only caller, with `BADADDR` |
    | `ida_search.find_data(flags)` | The model always searches down, which is what the plugin used to ask for. | harmless in that direction; `SEARCH_UP` would be wrong |
    | `idautils.XrefsFrom(flags)` | `XREF_EXACT` (9.5) decides what a pointer to a *Thumb* function means, and the model has no Thumb code. | blind spot; the plugin passes the flag anyway, so a 9.5 database is where it gets tested (§7) |
    | `ida_typeinf.apply_tinfo(flags)` | `TINFO_DEFINITE` makes IDA refuse a type it is not sure fits; the model applies it. The plugin passes the flag (`ida_compat.py:763`). | **blind spot**: a test cannot show IDA refusing, and the plugin treats `False` as "not applied" and reports it |
    | `ida_typeinf.tinfo_t.create_udt(decl_type)` | Only structs are modelled -- there is no union or enum declaration type. | harmless |
    | `ida_typeinf.tinfo_t.set_udm_type(etf_flags)` | `ETF_*` decides how existing type references are rewritten; the model just replaces the member's type. | harmless |
    | `ida_typeinf.tinfo_t.find_udm(strmem_flags)` | The flag changes how a member *string* is matched; the model matches by name. | harmless |
    | `ida_typeinf.tinfo_t.set_named_type(til, ntf_flags)` | The model has one type library (`structstore`); `til` and `ntf_flags` select storage. | harmless |
    | `ida_typeinf.tinfo_t.get_named_type(til, btf_flags)` | Same single type library. | harmless |
    | `ida_typeinf.tinfo_t.rename_type(ntf_flags)` | Same; the plugin does not call it. | harmless |
    | `ida_typeinf.tinfo_t.set_type_cmt(is_regcmt, etf_flags)` | The model keeps one comment per type; repeatable versus regular is not modelled. | blind spot for the repeatable comment -- the plugin writes the regular one |
    | `ida_typeinf.parse_decls(til, decls, printer, hti_flags)` | **A stub that returns 0 and parses nothing.** | blind spot: nothing calls it, and a test that did would believe a declaration had been taken |
    | `idc.set_member_type(sid, member_offset, flag, typeid, nitems, target, tdelta, reftype)` | **A stub that returns 0 (success) and changes nothing.** The parameter names are `idc.py:4286`'s, since round 71 (§4.31). | blind spot, same shape as `parse_decls`; the plugin uses `add_struc_member()` instead |

31. **The Python layer is documentation too (round 71).** `calls` and
    `signatures` used to read `apidoc/ida_*.py` and the `pywraps/py_*.py`
    fragments. The SDK also ships `plugins/idapython/python/` -- `idc.py`,
    `idautils.py`, `idaapi.py`, `idadex.py` -- which is hand-written Python with
    real signatures, and it is the only place where `idc.add_struc_member(...)`
    is spelled out (`idc.py:4184`: six required arguments and three defaults)
    although `apidoc/` has no entry for it at all. Harvesting it moved the
    comparison from **11 to 25** model callables and from **7 to 16** call
    sites.

    It found four kinds of thing, all of them in the model; the plugin was
    right:

    | Model function | `idc.py` | What was wrong |
    | --- | --- | --- |
    | `idc.add_struc(index, name, is_union)` | :4130 | all three arguments were optional here, so `add_struc()` passed in the model and is a `TypeError` in IDA |
    | `idc.add_struc_member(...)` | :4184 | the six required arguments were optional too; the model's signature is now the documented nine, `target=-1, tdelta=0, reftype=REF_OFF32` included |
    | `idc.get_struc_size(tid)` / `idc.get_struc_name(tid)` | :3901 / :3891 | the parameter was called `sid`; a keyword caller (`get_struc_size(tid=...)`) would have broken |
    | `idc.set_member_type(...)` | :4286 | three parameters, wrong names; it is the documented nine (`sid, member_offset, flag, typeid, nitems, target=-1, tdelta=0, reftype=REF_OFF32`), of which the model reads none (§4.30) |

    And one false alarm of the checker's own making, which is the more
    interesting half. `signatures` used to match a model function against *any*
    module that spelled the same short name. With the Python layer harvested
    that paired `ida_name.demangle_name(name, disable_mask, demangle)` with
    `idc.demangle_name(name, disable_mask)` -- a wrapper with two arguments --
    and `ida_bytes.create_struct(ea, size, tid)` with
    `idc.create_struct(ea, size, strname)`, a *name* where the other takes a
    tid. Two "mismatches" that were the rule's fault, not the model's. The rule
    is now the documented mapping only: a `py_<stem>` fragment belongs to
    `ida_<stem>` (`py_idaapi` is `ida_idaapi`), and nothing else matches across
    modules. That is why the compared count is 45 today (28 before round 207
    read the *classes* of `pywraps/` -- `Form`, `Choose` -- and not only its
    functions) and not the 46 the loose rule printed; the tightening is worth
    more than the number it cost.

    The **78** still unresolvable are not one thing, and the tool says which
    now: **3** are names the SDK exports by name and no header or Python file
    signs, **36** are the model's own -- **35** by one of three rules (`MOCK_`
    knobs, a name with a leading `_`, a member of the model's `_StdDirtree`) and
    **1** named one by one -- **36** are Python protocol methods, and **3** are
    names another class documents; **0** of them are unclassified, and the check
    exits 1 on one.  (Round 223 asked the old first group -- 41 names "neither
    the Python layer nor a header mentions" -- what each of them was, which is
    where the three export-list names came from, and removed two names the model
    had invented on SDK types: item 178.)  Round 217 took it from 131 by
    reading a method's declaration out of the body of the class its key names
    (§172) -- 51 of the model's methods are compared that way.  Until round 216 this paragraph said the first group's
    "Python arity exists nowhere in the SDK, and comparing them against the C++
    parameter counts would be a guess dressed as a check" -- and the walk that
    finally did the comparison found that the guess was right about 75 of them
    and *wrong about two*: `apply_tinfo()` and `parse_decls()` had defaults the
    prototype does not have.  The declaration is now a route of its own (§171),
    the two are fixed, and what is left is a remainder that a header really does
    not answer.

32. **A citation is checkable only if the cited line names something (round
    72).** `citations` used to flag a row as "worth a look" when no word of the
    citing sentence appeared on the cited line. That is a question the citation
    format cannot answer: a table cell (`| `vmsg` | kernwin.hpp:7751-7759 |`)
    or a parenthetical (`loader.hpp:621-624, `py_idaapi.py:335-342``) carries
    no words of its own, so the list was 170 rows long and most of it was the
    prose, not the citation.

    The rule now asks what kind of line the citation lands on, which is a
    property of the SDK file and needs no guessing:

    | Kind | Count | Why it needs no flag |
    | --- | --- | --- |
    | names a symbol the header's module exports | 458 | the reader can look the symbol up; this is what a header citation is for (`name.hpp` is checked against `ida_name`'s export list, not the whole SDK's, so a citation into the wrong header does not pass on a coincidence) |
    | the `\param`/`\return` comment for a parameter or return value | 11 | it names no symbol because it *describes* one; a `\param X` row is checked against the sentence, which has to name `X` |
    | a line of code (a pywrap, the Python layer) | 94 | it documents behaviour -- "the adapter forces `CFEAT_*` on" -- where the claim is about control flow, not a name |
    | nothing | **0** | a brace, the middle of a parameter list, an `enum`'s own name. Eight were; see below |

    Eight citations landed on "nothing". Six were wrong in the same small way
    -- one line off the thing they were about; the other two were the
    checker's own fault:

    | Symbol | Now | What was at the old line |
    | --- | --- | --- |
    | `TERR_*` | typeinf.hpp:2394-2404 | the `enum tinfo_code_t` header (2392) -- a type name, which no module exports; the members start at 2394 |
    | `create_array`'s size (twice) | typeinf.hpp:5981-5982 | the tail of the parameter list and a `{` (5979-5980); the size comes from `array_type_data_t ai(base, nelems)` |
    | `\param maxea` | bytes.hpp:116, unchanged | the comment was right and the checker was wrong: the sentence names `maxea` *after* the citation |
    | `\return` of `find_udm` | typeinf.hpp:3724, unchanged | the same: a `\return` line makes a claim about a value, and only `\param` can be checked by name |
    | `XREF_EXACT` | xref.hpp:217-219 | a continuation line (218) of the `///<` note that starts at 217 |
    | `refinfo_t` | nalt.hpp:1027 | the comment line above the struct (1026) |

    The two that were the checker's fault were a sentence that names the
    parameter *after* the citation and a `\return` line that has no name to
    check -- the ratio to expect from a rule that reads prose.

    What this does **not** do is confirm that the cited line supports the
    *value* claimed -- that a citation of `kernwin.hpp:3202` for `CH_MODAL ==
    1` is right. `constants` answers that for the model's constants and the
    tests (`tests/test_apidocs.py` asserts 300+ of these values); for the prose
    in §4 there is no machine check, and this one no longer pretends to be one.
    A citation into a header that names the right symbol on the wrong line
    still passes.

33. **The numbers in this file are hand-written, and one of them was wrong
    (round 73).** The table in §1 is prose: rounds 70, 71 and 72 each changed
    what `tools/sdk_check.py` prints and each had to edit the table by hand.
    Round 71 left the `arguments` row saying **"64, in 39 functions"** while the
    script printed **66** -- the five parameters that round added with the
    corrected `idc.set_member_type()` signature were counted in the script and
    not in the table, and nothing noticed for two rounds.

    The block in §1 now holds the script's own summary lines verbatim, and
    `sdk_check.py counts` compares them:

    ```
    counts: 9 summary lines in docs/ida-9.5-api-check.md, 9 agree, 0 stale
    ```

    Putting the pre-round-71 numbers back (`349 signatures`, `246 without a
    documented signature` for `calls`) turns it red and names the line:

    ```
    counts: 9 summary lines in docs/ida-9.5-api-check.md, 8 agree, 1 stale
      ! docs/ida-9.5-api-check.md line 67
          the doc:    calls: 253 call sites, 349 signatures, 0 problems, ...
          the script: calls: 253 call sites, 873 signatures, 0 problems, 237 ...
    ```

    (That example was written with the `file:line` form first, and `citations`
    counted the line number in it as a citation to whatever file the previous
    sentence had named -- a file name in this documentation is a claim, even
    when it is inside a quotation of a script's output.)

    `counts --update` rewrites the block from the current run, which is how the
    other rounds would have done this if it had existed. The block is compared
    byte for byte (one line ends in `": "`, the export list that is empty
    today), so an editor that strips trailing whitespace shows up as a stale
    line -- the fix is `--update`, not a hand edit.

    What it does **not** guard:

    * the prose. Every number in the §1 table, in §4 and in `README.md` is
      still written by hand; the block is one canonical copy, and a prose row
      can contradict it without `counts` saying so (the `arguments` row above
      was fixed by hand in this round, not by the script);
    * the *meaning* of a number. `counts` compares the script with the file, so
      if the script counts the wrong thing the documentation faithfully
      reproduces the mistake -- rounds 70-72 are the record of how often that
      was the case (§4.27, §4.31, §4.32).

34. **Quotation marks next to a citation mean the SDK's words (round 74).**
    About half the citations in this file come with a quotation -- the header's
    sentence that settles the question -- and nothing checked them: a quote is
    the one kind of citation a machine can verify, and this file was not using
    that. `citations` now takes every phrase in quotation marks on a line with a
    citation and requires it to appear in the file that line cites, within
    sixteen lines above the cited line and twenty-five below it (IDA writes the
    comment above the declaration, the Python layer writes it below). Emphasis,
    backticks, comment markers and an ellipsis are normalised away, and an
    ellipsis makes two quotations that both have to be found.

    Twenty-five phrases are quoted next to a citation, and all twenty-five are
    in the cited file. Seven were not, and the reason splits in two.

    **Five were this file's own words in quotation marks** -- a reader could not
    tell them from the SDK's:

    | Was | Now |
    | --- | --- |
    | `"does this chooser have rows"` (a probe `get_chooser_rows` was being used for) | a cheap probe for whether the chooser has rows |
    | `"skip the check"` (what `SN_NOCHECK` does *not* mean) | the flag does **not** mean skipping the check |
    | `"append to the popup"` (`attach_action_to_popup`'s defaults) | default to appending to the popup |
    | `"let IDA find the end"` (`add_func`'s second address) | defaults to letting IDA find the end |
    | `"is there a function here?"` (`get_func`, which the plugin used as an existence test) | or to know whether there is a function at the address |

    **Two were quotations that had been reworded**, which is the failure that
    matters, because a reworded quotation still reads like the SDK's words:

    | Was | The SDK | Now |
    | --- | --- | --- |
    | `"offset: -1 means to add at the end"` | idc.py:4184 -- "offset of the new member", then "-1 means to add at the end of the structure" | `"offset of the new member … -1 means to add at the end"` |
    | `"replace invalid chars silently … by '_'"` | name.hpp:57-60 -- "Replace invalid characters silently … will be replaced by '_'" (the character itself is `SUBSTCHAR` `'_'` at pro.h:5223) | `"Replace invalid characters silently … will be replaced by '_'"` |

    Two checker bugs came out of it. A citation that names a directory was
    resolved by *base name*, so `apidoc/ida_typeinf.py:298` was being read as
    whatever `ida_typeinf.py` the walk met first; it is now resolved by path,
    with the longest suffix of the given path that exists in the tree (one
    citation names `src/plugins/idapython/python/init.py`). And
    `python/ida_typeinf.py` is not a file, but a citation to a `.py` that does
    not exist was skipped in silence rather than reported.

    What it does not prove:

    * that the quoted words *mean* what the sentence uses them for -- only that
      they are in the file near the line (a phrase that appears there for
      another reason passes);
    * that a reflowed quotation is complete. The ellipsis is the author's
      statement that something was left out, and nothing checks what;
    * anything about the first cell of a table row, which states the claim the
      later cells cite the source for (§3), or about a quotation of fewer than
      three words, which cannot be told from emphasis.

35. **Most of the uncovered call sites were never going to be covered (round
    75).** `calls` said "237 without a documented signature", which reads like
    237 unanswered questions. It is not: three quarters of them are calls that
    no signature could ever answer, and the check now says which is which.

    | The call site | Count | Why no signature applies |
    | --- | --- | --- |
    | compared with a documented Python signature | **59** (10 names) | -- |
    | calls this repository's own `ida_compat` | 42 (16 names) | not IDAPython at all; the model's own module |
    | constructs an SDK type (`tinfo_t()`, `udm_t()`, `segment_info_t()`, …) | 28 (11 names) | no `apidoc` gives a *class* a signature; comparing a constructor with a function would be comparing two different things |
    | an IDAPython function with no Python signature | **124** (54 names) | the honest remainder: `ida_bytes.get_32bit`, `ida_funcs.get_func_name`, `ida_name.set_name`, … |

    The 59 is also new. The check looked a call site up by its own name
    (`ida_idaapi.require`) and never tried the `py_*.py` fragment of its module,
    although `signatures` has mapped `py_<module>` to `ida_<module>` since
    round 71 (§4.31) -- so 43 `ida_idaapi.require` calls and 16 others were
    reported as blind when the SDK documents them. They all fit: 0 problems.

    Two more silent holes went with it. `python/idaapi.py` is a SWIG *template*
    -- it starts with `${IMPORTS}` -- so it did not parse, and its signatures
    were dropped without a word; placeholders and `<%! %>` guards are now
    stripped before parsing, and a file that still will not parse is reported
    (`calls` prints "could not be read"), because a file the harvester skips in
    silence is a hole neither check can see.

    What is left is the number to read: **54 names, 124 call sites**, each in
    the headers but with no Python signature anywhere. Getting at them means
    parsing C++ declarations, which is a guess dressed as a check (§7) -- so
    they stay listed, not checked.

36. **A name can be in three places, and the checks looked in one (round 76).**
    `calls` printed

    ```
    calls: 0 of the 75 called names are not in the export list
    ```

    and that was true by luck rather than by test. The test was

    ```python
    if key not in exported and text is not None and \
            not re.search(r"\b" + func + r"\s*\(", "\n".join(text)):
        unknown.append(key)
    ```

    where `text` is the module's header and is `None` for every module whose
    name does not start with `ida_` -- so **every `idc.` call skipped the test
    without being looked at**. It did not matter there only because the six
    `idc.` names the plugin calls happen to have documented signatures, which
    `calls` compares separately; a seventh would have been invisible.

    The reason `idc` has no header is that it has no header to have:
    `api_contents.brief` documents 18,161 names and **not one of them is in
    `idc`** -- the legacy Python module that `import idc` still resolves to is
    in `plugins/idapython/python/idc.py`, 362 functions and a page of aliases,
    and it is not a SWIG module at all. So a name now has three homes, and
    `name_route()` asks them in order:

    | Where | Which names | Called by the plugin |
    | --- | --- | --- |
    | the export list (`api_contents.brief`) | 18,161 names | 69 of the 75 |
    | the module's own header (`ida_bytes` -> `bytes.hpp`) | the C++ declarations | 0 (all of them are in the export list too) |
    | the module's Python source (`python/`, `apidoc/`, `pywraps/`) | names the Python layer adds, **and aliases** | 6, all `idc.*` |

    The alias case is what a `def` scan misses: `idc.jumpto` is not a function
    in `python/idc.py`, it is one line at :573 -- `jumpto = ida_kernwin.jumpto`
    -- and the plugin called it twice, through `ida_compat.jump_to()` now
    (mc_tree.py:35, pci_chooser.py:37). The first draft of this round's scan said it was
    missing; the parser that reads assignment targets says it is there. Round 90
    followed the alias to its home: the function is `jumpto(ea_t, int, int)`
    (kernwin.hpp:5337), the model defines it in `ida_kernwin` and leaves `idc`
    with the same one-line alias 9.5 has, and its two unread arguments are read
    now (§49).

    The same three homes test the other direction, which is the one the docs
    care about more: **a name the model invents**. `signatures` now resolves
    every module-level function the model defines the same way, and one of them
    was in no home at all:

    | | |
    | --- | --- |
    | `ida_idaapi.get_kernel_version()` | `tests/mock_ida/ida_idaapi.py`, line 21 |

    In 9.5 the function is `ida_kernwin.get_kernel_version()`
    (kernwin.hpp:1424, and `api_contents.brief` lists it under `ida_kernwin`);
    `ida_idaapi` has never had it. The mock had **both** -- the real one at
    `tests/mock_ida/ida_kernwin.py`, line 136, which the plugin uses
    (ida_compat.py:118) and the tests patch, and an unused copy on the wrong
    module. It was not harmless: it was one of the 151 names
    `signatures` reported as "the Python layer never mentions", i.e. it sat in
    the one bucket where an invented name and an undocumented one look the
    same. The copy is gone; the check fails the build if another appears.

    One more number was in the same position -- quoted, meaningful, and
    compared with nothing: README says how many things this comparison fixed,
    and it said **34** while the file had 35 sections (round 75 added one and
    nobody looked) and 36 now. `counts` reads both numbers and fails when they
    disagree, or when the sections are not a run of 1..n -- a number that
    nothing compares is a number that is already wrong, only nobody knows it
    yet.

37. **A signature is documented under another module's name (round 77).**
    `signatures` reported "63 documented only for another module or class",
    which sounds like 63 near misses. It was not: 33 of the 63 are
    `__init__`/`__repr__`/`__len__`/`__iter__`/`__getitem__`, and the "match"
    was the short name hitting `qfile_t.__init__` -- one of seventeen unrelated
    constructors. A name is not evidence that two functions are the same.

    What *is* evidence: the same short name, the same **owner** (a module-level
    function, or a method of a class of the same name), and the same first
    parameter. Under that rule 18 of the 63 are the *same function* documented
    in the legacy `idc` module, because `import idc` still resolves to
    `python/idc.py`, which re-states `bytes.hpp`, `funcs.hpp` and `name.hpp`:

    | Model | Documented as | |
    | --- | --- | --- |
    | `ida_bytes.is_code(f)` … `is_byte(f)` (nine predicates) | `idc.is_code(f)` … | the same `bytes.hpp` predicate |
    | `ida_bytes.prev_head(ea, minea)`, `next_head(ea, maxea)` | `idc.prev_head`, `idc.next_head` | the pywrap passes both positionally |
    | `ida_bytes.create_struct(ea, size, tid, use_offsets)` | `idc.create_struct(ea, size, strname)` | the wrapper resolves the name to a tid, so the third parameter is named differently -- the one name hint in the report |
    | `ida_funcs.get_func_name`, `get_func_flags`, `set_func_flags` | `idc.*` | |
    | `ida_name.get_name`, `set_name`, `demangle_name` | `idc.*` | |

    All 18 were then compared, and **two of them did not fit** -- both real, both
    in the mock, both invisible until the comparison existed:

    | Model | IDA | What was wrong |
    | --- | --- | --- |
    | `ida_name.demangle_name(name, disable_mask=0, demangle=None)` | `idc.demangle_name(name, disable_mask)` passes both positionally to `ida_name.demangle_name` (python/idc.py:1684) | the mock made `disable_mask` optional, so `demangle_name("?x")` passed here and raises in IDA -- a mock *more permissive* than IDA, the dangerous direction. `disable_mask` is required now |
    | `ida_name.get_name(ea)` | `idc.get_name(ea, gtn_flags=0)` (python/idc.py:1671) | the mock refused `gtn_flags`, so a test could not use a flag IDA accepts -- the safe direction, but still a difference. The parameter is there and ignored, which puts it on the §4.30 list (§4.30) |

    The other 45 stay unresolved, and the report says what they are instead of
    implying they are near misses:

    | | |
    | --- | --- |
    | 34 Python protocol methods (`__init__`, `__repr__`, `__len__`, `__iter__`, `__getitem__`) | the SDK's Python layer documents no signature for any of them: they are SWIG-generated, and `apidoc/` documents the class, not its protocol |
    | 12 a name that belongs elsewhere with another signature | `ida_funcs.set_func_cmt(f, cmt, rptble)` against `idc.set_func_cmt(ea, cmt, repeatable)`: the first parameter is a pointer in one and an address in the other, so the two are not interchangeable at the call site and are not compared |
    | 150 names the Python layer never mentions | the honest remainder (§4.35) |

38. **The third argument of `ask_file()` is a title, not a mask (round 79).**
    All three file dialogs of the plugin -- saving a port file, reading one, and
    exporting a report -- passed a bare wildcard as the third argument:
    `ask_file(1, default, "*.json")`. That argument is the dialog's **title**:

    | Evidence | |
    | --- | --- |
    | `:param prompt: The dialog title, optionally prefixed with a filter` | apidoc/ida_kernwin.py:248 |
    | "The prompt can start with `FILTER ` followed by a filter description, a newline, and the dialog title." | apidoc/ida_kernwin.py:236 |
    | the official example, `ask_file(False, None, "FILTER Text files\|*.txt\|Programs\|*.exe;*.dll\nSelect a file")` | apidoc/ida_kernwin.py:241-244 |
    | "The 'format' parameter can contain a 'FILTER' description" | kernwin.hpp:8639-8650 |
    | `\param format` "printf-style format string with the dialog title, possibly including a filter" | kernwin.hpp:8650 |

    So the dialog was **titled `*.json`** and listed **every** file: no filter
    reached the user, and the title read like a leftover. The fix puts the
    documented form in the argument -- a `FILTER ` description, a newline, a
    sentence (`READ_PROMPT` and `SAVE_PROMPT` in `pci_port.py`, the same in
    `pci_report.export()`) -- and this is what a real IDA shows for it.

    Two consequences of the same header, both now tested:

    | The header says | So |
    | --- | --- |
    | `AS_PRINTF(3, 4) inline char *ask_file(bool, const char *defval, const char *format, ...)` (kernwin.hpp:8654) | the title is a **printf format string**: a `%` in it is a directive, not text. No title of the plugin has one, and the two tests assert it |
    | `defval` "may be nullptr may be or a wildcard file name" (kernwin.hpp:8648) | a bare name is a legal `defval`, which is what the remembered name of the port dialogs passes (§9, round 78) |

    What hid it for eighteen rounds: the model's `ask_file` answers with
    `ASK_FILE_ANSWER` and **never looks at its arguments**
    (`tests/mock_ida/ida_kernwin.py`, line 113, and the §4.30 row that says so), so no
    test could see a title where a mask was meant. The two new tests read the
    three arguments instead of the answer:
    `test_port.TestTheMenu.test_the_dialogs_have_a_title_and_a_json_filter` and
    `test_report.TestReport.test_the_export_dialog_has_a_title_and_a_filter`.

39. **`SN_FORCE` writes a name nobody asked for (round 80).**
    The port's names and the Method Classifier's prefixes went in through
    `set_name(ea, name, SN_NOCHECK | SN_FORCE)`. The first flag was read when
    the row in §1 was written; the second was never read, and it is the one that
    changes the *name*:

    | The header says | |
    | --- | --- |
    | `SN_FORCE 0x800` -- "if the specified name is already present in the database, try variations with a numerical suffix like '_123'" | name.hpp:81-83 |
    | `SN_CHECK 0x00` -- "Fail if the name contains invalid characters." | name.hpp:56 |
    | `SN_NOCHECK 0x01` -- "Replace invalid characters silently." | name.hpp:57 |
    | `SN_NOWARN 0x100` -- "don't display a warning if failed" | name.hpp:73 |
    | `set_name()` returns "0 failure, a warning is displayed" | name.hpp:49 |
    | the declaration: the flags are the `SN_` bits, `0` by default | name.hpp:51 |

    So a port of `Dog::speak` into a database where another function already
    held that name did **not** fail. It stored `Dog::speak_1`, and the counters
    said `renamed`. The tool's own rule is that a wrong name is worse than no
    name; `Dog::speak_1` is a wrong name that looks right. Measured in the model
    with the flags as they were and the model corrected (the fix below):

    ```
    [PyClassInformer] Ported the names of 2 vftables: 3 renamed, 1 kept their name.
    0x140001030 -> Dog::speak_1
    ```

    What hid it was the model. `tests/mock_ida/ida_name.py` read `SN_FORCE` as
    "overwrite the name at this address" -- which no flag means, since a name at
    that address is replaced anyway -- and never gave a duplicate the numerical
    suffix, so `SN_NOCHECK | SN_FORCE` succeeded everywhere and no test could
    tell. The model now keeps the four documented behaviours: replace without a
    flag, fail an invalid character under `SN_CHECK`, replace it under
    `SN_NOCHECK`, and a duplicate is a failure unless `SN_FORCE`, which gets
    `_1`, `_2`, ... (`image.owner_of_name()` says who holds a name).

    The plugin changed in two places, and the second is the general rule:

    | Change | Why |
    | --- | --- |
    | `SN_NOWARN` alone (`pci_port`, `method_classifier`) | validated (the name is checked before), no warning dialog per slot in a loop over hundreds of them, no suffix, no silent `_` |
    | the name is **read back** (`pci_port._write_name()`, `method_classifier.rename_func()`) | whatever the flags did, the counter is about the name the database now holds; a different one is a failure that names the address |

    Tests: `test_port.TestApplying.test_a_name_this_database_already_holds_is_not_varied`
    (the slot keeps its `sub_` name, `1 failed`, the warning names the address,
    and the address that held the name still holds it),
    `test_ui`'s `test_a_prefix_is_not_added_to_a_name_this_database_holds`, and
    `test_apidocs`'s `test_set_name_models_the_documented_flags` for the model.

40. **A clock is not a citation, and neither is a slice (round 81).**
    The citation rule reads a file name, a colon and a line number, and it reads
    a bare line number as the next line of the file cited before it
    (`name.hpp:57, :81`). Two things that are a number after a colon were read
    as citations:

    | Line | What the rule counted |
    | --- | --- |
    | `"generated": "2026-11-08T10:30:00"` | the minutes and the seconds -- line 30 and line 0 of whatever file the sentence cited last: **six** of the repository's citations were clock times |
    | `row[:8]`, `row[1:240]`, `names[:10]` | a line of the header the module had just cited, so one citation of `name.hpp:81` above made every slice below it a citation of `name.hpp` |

    Neither is checkable: line 30 of a header is a comment line, so the report
    said the citation was worth a look, and the number of citations the
    documentation quotes was six too high. A bare citation now has to *not*
    follow `[`, `]` or a digit, which is what a slice and a clock have in front
    of the colon (`tools/sdk_check.py`, `citations_in()`), and the count fell
    from 624 to 617 with no hard error either way -- the six were noise, not
    missing evidence (this section cites `name.hpp` three times itself, which is
    why the block below quotes 620 and not 617).

    Round 80 met the same thing from the other side: a test module with no
    citation of its own had its slices read against the file the *previous*
    citation in it named, and the way out found then was to stop citing there.
    That is a workaround; this is the rule.

    Tests: `test_sdk_check.TestWhatIsNotACitation` pins a named citation, a bare
    one, a clock, four slice shapes, and the end position the caller reads a
    range from; `test_sdk_check.TestTheCitationLoop` runs the whole loop over a
    one-line documentation file, so a range read from the start of the citation
    instead of its end is a failure.  Seven edits to the rule were tried and six
    are caught -- dropping the guard, dropping the bracket, dropping the digits,
    reading a range from the citation's start, yielding the wrong end, and the
    clock.  The seventh, anchoring a quotation window at the citation's end
    instead of its start, changes nothing here: no citation in the repository
    starts and ends in different cells of its table row.

41. **No database holds a name of 512 characters (round 82).**
    `name.hpp:26` fixes the maximum -- ``MAXNAMELEN`` 512, "with the trailing
    zero" -- and the model carried the constant without ever using it, so it
    stored any length at all.  A demangled C++ template is easily 600
    characters:

        ?draw@Painter@@UEAAXPEAV?$vector@V?$allocator@VShape@@@...

    The port handed such a name to `set_name()` and the count called the slot
    renamed.  A real database holds a truncated name or none at all, and either
    is a name nobody asked for -- the round-80 rule.

    The header says what the maximum *is*, not what happens past it: `name.hpp`
    lines `:48-49` document the two return values of `set_name()` and nothing
    else, so a refusal, a truncation and the variation `SN_FORCE` promises are
    all consistent with the page.  The tool therefore does not ask.  `plan()`
    refuses the slot with `too_long` **before** `set_name()` is called (a test
    spies on the call), the warning gives the length and the maximum
    (`MAX_NAME_LENGTH`, `pyclassinformer/pci_port.py`), and the count says
    `1 too long for IDA` -- which is not the same as "had no name in the port
    file".  The model refuses a name of `MAXNAMELEN` characters or more itself,
    as one more way it can say no.

    Which of the three a real IDA does is item 9.47 of
    `docs/real-ida-checks.md`.

    Tests: `test_apidocs` pins the model's boundary (511 accepted, 512 refused);
    `test_port.TestApplying` pins both ends of it through a whole port -- 511
    characters written and read back, 600 refused with the sentence and the
    counter, and `set_name()` never sees the long name.

42. **A name's kind is a flag, not a prefix (round 83).**
    The port replaced a function's name only when that name looked like IDA's
    own, and decided it from the first characters (a list of dummy prefixes).
    IDA answers the question itself, in the item flags:

    | Kind | Predicate | Header |
    | --- | --- | --- |
    | dummy, "with special prefix" (`sub_140001000`) | `has_dummy_name()` | bytes.hpp:927 |
    | auto, "no special prefix" | `has_auto_name()` | bytes.hpp:933 |
    | user-specified | `has_user_name()` | bytes.hpp:943 |

    The guess is wrong in both directions, and the second direction was already
    in this repository's numbers:

    - an analyst's `sub_parse_header` reads exactly like `sub_140001000`, and the
      port **overwrote a name somebody wrote** -- the harm of round 80 from the
      other side;
    - a name IDA generated with no special prefix carries none of the prefixes,
      so the port kept it for ever and counted `kept their name`.

    `ida_compat.name_kind()` asks: `dummy`, `auto`, `user`, or `None` when this
    IDA cannot answer (`has_*` or `get_full_flags` missing, or the address is not
    in the program -- `get_full_flags()` documents `0` for that, bytes.hpp:287-289).
    `None` falls back to the prefix guess, which is the best an older IDA allows.

    The model could not tell either: it stored a name as a string and nothing
    else, so a test could not write one kind and assert the other.  It now keeps
    the kind -- dummy for the names its own analysis makes, auto on `SN_AUTO`
    (`0x20`, name.hpp:66), user for every `set_name()` call -- and
    `has_dummy_name()` and the other two answer from it, the way the header's one
    comparison of `F & FF_ANYNAME` does.

    Two tests in `test_ui` used `set_name()` to *simulate* IDA's `nullsub_3`; in
    a real database that call writes a user name, so they now hand the name to
    the model the way the analysis would.  Their subject does not change: one
    still pins the class prefix reaching an empty method, the other still pins
    that a duplicate is the only reason a name stays.

    Tests: `test_ida_compat.TestTheKindOfAName` (the three kinds, an address with
    no name, an IDA that cannot answer), `test_apidocs` (the three kinds as the
    model holds them, `SN_AUTO` and `SN_NON_AUTO`), and both directions in
    `test_port.TestApplying` -- an analyst's `sub_`-named function kept, an auto
    name without a prefix replaced.

43. **The address IDA wants is the function's start (round 84).**
    Three parameters are about the same address, and exactly one of them accepts
    an address inside the function:

    | Call | The header says | Header |
    | --- | --- | --- |
    | `set_name(ea, …)` | "tail bytes can't have names" | name.hpp:39 |
    | `set_func_flags(ea, flags)` | "ea start address of the function chunk" | funcs.hpp:913 |
    | `get_func_flags(ea)` | "ea any address in a function chunk" | funcs.hpp:881 |

    A vftable slot is usually the first instruction of its function, and then all
    three addresses are one, so nothing looks wrong.  A slot that points into the
    middle of a function -- a thunk, a body two methods share -- is the case the
    headers separate, and the two callers had it wrong in different ways: the
    port wrote the name at the function's start but set the library flag at the
    slot, and the classifier wrote both there.

    The model accepted a name on a tail byte and flags at any address, so the
    tests could not tell the two addresses apart; it now refuses both the way the
    headers do (a name on a tail byte, flags by anything but the chunk's start),
    and both callers ask `ida_compat.func_start()` first.

    Tests: `test_apidocs` pins the model (flags only by the start, the same flags
    read from any address, no name on a tail byte); `test_port.TestApplying` and
    `test_ui` run a real port and a real classification with the first slot four
    bytes into its function, and check that the name and the flag land on the
    function's start while the slot keeps its own name.

    The three line numbers were wrong on the first pass -- 37 and 914 instead of
    39 and 913 -- which is what the citation checker cannot catch: line 37 is the
    comment for the parameter and line 914 the comment for the next one, so both
    resolve and both look plausible.  A claim about a sentence needs the sentence,
    not just a line that exists.

44. **"No function at this address" is the empty answer, not `None` (round 85).**
    `get_func_name()` fills a `qstring` and answers with the **length** of the
    name -- "``\return`` length of the function name" (funcs.hpp:516) -- so an
    address that lies in no function is a length of zero.  Four call sites in the
    classifier tested `is None` instead:

    | Site | What it does with the answer |
    | --- | --- |
    | `change_dir_of_ctors_dtors()` | builds a tree path out of it |
    | `change_dir_of_vfuncs()`, twice | tries `add_func()` and then re-reads it |
    | `rename_func()` | decides whether there is a function to name |

    The model answered `None`, which is why the guards looked right and stayed
    right: no test could produce the answer a real IDA gives.  With the model
    answering `""` two of them misbehaved:

    - `rename_func()` named an address that holds **no function at all** -- the
      slot keeps a dummy name, `func_start()` is `BADADDR`, and the name went to
      the slot itself;
    - the ctor move built the path `"/"` out of the empty answer, and `"/"` is
      exactly what the tree answers for an entry it does not know, so the move
      would have renamed the **root** of the Functions tree into the class
      folder.

    What the wrapper does with a length of zero is not written down: the export
    list has `ida_funcs.get_func_name` and no signature, and the `.py` wrappers
    do not mention it.  So `ida_compat.func_name()` answers `""` -- it does not
    guess between `""` and `None`, it turns both answers into one -- and the four
    callers test the value.

    Tests: `test_ida_compat.TestTheFunctionName` (the empty answer, and a wrapper
    that answers `None`), `test_apidocs` (the model: no function is `""`, any
    address in the chunk gives the same name), `test_ui` (a slot whose function
    was deleted is not renamed and keeps its name; one is given a function and
    then moved into its class folder; a ctor address with no function is never
    moved from the root).

    Item 9.50 of `docs/real-ida-checks.md` is the measurement: print
    `ida_funcs.get_func_name()` for an address in no function and write down
    which of the two it is.  Nothing in the plugin depends on the answer any
    more, which is the point of the helper.

45. **The default button of "may I write this?" is No (round 86).**
    `ask_yn(deflt, prompt)` documents `deflt` as "the default choice, one of the
    ASKBTN_ constants" (apidoc/ida_kernwin.py:202), and the answers are the three
    buttons of `kernwin.hpp:8359-8361`: `ASKBTN_YES` 1, `ASKBTN_NO` 0,
    `ASKBTN_CANCEL` -1 -- with Esc giving the cancel one (apidoc, `:204-205`).

    The port asked the confirmation with `deflt = 1`, the Yes button, so a
    user who pressed Enter -- or clicked the highlighted button out of habit --
    wrote names into the database.  That is round 80's rule broken by a keystroke
    instead of by a flag.  The question is now asked with `ASKBTN_NO` and the
    answer compared with `ASKBTN_YES`, so Enter and Cancel both leave the
    database alone.

    The model could not have caught it: `ask_yn()` threw `deflt` away and always
    answered with the scripted value, so a question whose Enter meant Yes was
    indistinguishable from one whose Enter meant No.  It now returns `deflt`
    when a test scripts "the user pressed Enter".

    The same model threw away the three arguments of `ask_file()`, where
    `for_saving` is "Whether the file will be used for saving" (apidoc/ida_kernwin.py:245)
    and `prompt` is "The dialog title, optionally prefixed with a filter"
    (apidoc/ida_kernwin.py:247).  The title half of that was round 79's defect;
    the other half is that a save dialog which opens as a read dialog is
    invisible until someone looks.  Both dialogs now record what they were
    asked, and one test reads the record: `for_saving` 1 for the save and 0 for
    the apply, a `FILTER ` prefix, a newline, a title after it and a file name
    offered.

    What the plugin asks is one fact, what a real IDA does with `deflt` another:
    item 9.51 of `docs/real-ida-checks.md` is the second.

    Both line numbers were wrong on the first pass -- 244 and 246 instead of 245
    and 247 -- and this time the citation checker caught it: line 244 is empty,
    so the citation was at a blank line.  Round 84's off-by-two could not be
    caught that way, because both of its wrong lines hold a sentence.

    Tests: `test_apidocs` (the three constants, Enter giving `deflt`, Esc giving
    `ASKBTN_CANCEL`, and a file dialog keeping its three arguments),
    `test_port.TestApplying` (a stray Enter writes nothing and says `Canceled`,
    a click on Yes still ports four names, and a click on Cancel -- the -1 --
    writes nothing either, which is what comparing with Yes rather than with
    "not No" buys) and `test_port.TestTheMenu` (the save
    dialog asks with `for_saving` 1 and the apply dialog with 0).

46. **"Did the comment get written?" is an answer, and three places dropped it
    (round 87).** `ida_bytes.set_cmt(ea, comm, rptble)` says, in the header,
    "``\return`` success" (bytes.hpp:2283; the declaration is :2285), and its
    ``comm`` parameter carries its own two empty cases: null means "do nothing
    (return 0)", an empty string deletes the comment (``comm``, ``bytes.hpp:2279``).
    The function-comment
    form answers the same way: ``set_func_cmt_ea()`` is "``\return`` success"
    (funcs.hpp:966, declaration :968), and ``ida_compat.set_func_comment()``
    passes that bool through.

    Four places in the plugin write a comment.  One read the answer from the
    start -- ``pci_port._carry_comment()`` says "IDA refused a comment" and
    counts a failure.  The other three threw it away: ``pci_annotate``'s
    ``set_code_comment()`` and ``set_func_comment()``, and the hierarchy comment
    of ``pci_port._set_repeatable_comment()``.  So a database that answered
    ``False`` got "1 data comment", "1 function comment" or "1 hierarchy
    comment" in the summary of a run whose comments are not there, and
    ``set_code_comment()`` told its caller the write had happened.

    Round 52 fixed the write that *raises*; this is the other half of the same
    question -- an answer of ``False`` without an exception.  Nothing in the SDK
    says *when* ``set_cmt()`` refuses, so the plugin only has to believe the
    answer, not predict it.

    The model was no help: ``set_cmt()`` answered ``True`` from every call, with
    a docstring that said the port reads the answer.  It now models the one
    refusal the header spells out (a null comment answers 0, recorded in
    ``REFUSED_COMMENTS``); a test that needs another refusal swaps the function
    out, which is also the only way to show that the caller *read* the answer.

    Tests: `test_apidocs` (the model's two answers), `test_annotation` (a
    refused data comment and a refused function comment are counted as failures,
    and ``set_code_comment()`` answers ``False``), `test_port.TestApplying` (the
    hierarchy comment refused end to end, while the item comments of the same
    run still write).  Item 9.52 of `docs/real-ida-checks.md` is the measurement
    on a real IDA.

47. **"Did the action get registered?" is an answer, and two places dropped it
    (round 88).** `register_action(desc)` says "``\return`` success"
    (kernwin.hpp:5645; the declaration is :5647), and so does
    `attach_action_to_menu(menupath, name, flags)` (:5752, declaration :5754).
    The SDK's own helper then shows what the two answers are for:
    "if ( !register_action(desc) ) return false; if ( !attach_action_to_menu(...) )
    { unregister_action(name); return false; }"
    (`register_and_attach_to_menu()`, kernwin.hpp:5810-5829 -- the two checks at
    :5821 and :5823, the cleanup at :5825).  An action that never reached a menu
    is a name nobody can invoke, and the SDK does not leave it behind.

    `pci_port.register_port_actions()` and
    `pci_chooser.register_export_actions()` did the two calls inside a `try`, so
    the only failure they could see was an exception.  A ``False`` is not an
    exception: it is the ordinary answer when the name is already taken.  Both
    therefore reported success to nobody -- the entries were simply missing from
    Edit/Plugins and nothing said why, which is the shape of the warning that
    already existed for the raising half (round 52).

    Both answers now go through one helper, `ida_compat.register_menu_action()`,
    which answers ``(ok, why)`` and does the SDK's cleanup when the attach is
    refused.  The interesting part is which ``False`` is *not* a failure: IDA
    loads a plugin again when its file changes, and the second
    `register_action()` answers ``False`` because the name is taken -- by this
    plugin.  `_OUR_ACTIONS` and `_OUR_ATTACHES` are that difference (the names
    and the menu entries this session registered); a ``False`` for a name that is
    not in them is the warning, one line per action, still once per name
    (`_REGISTER_FAILED`).

    The model always had the answer: `tests/mock_ida/ida_kernwin.py` returns
    ``False`` for a duplicate name and for an already-attached action, and never
    raises.  That is the point -- a mock that answers something the plugin never
    reads hides the defect, which is why the raising half (round 52) and this
    half had to be found separately.  Nothing here predicts *when* IDA refuses;
    the plugin only believes the answer when it gets one.

    Tests: `test_ui.TestExportActions` (``False`` from `register_action()` for a
    name this plugin does not own is a failure and the name is not attached;
    ``False`` from `attach_action_to_menu()` gives its own sentence and the
    action is unregistered; a second load of the plugin prints nothing; the three
    export entries are reported end to end, once) and `test_port.TestTheMenu`
    (the same end to end for the three port entries).  Item 9.53 of
    `docs/real-ida-checks.md` is the measurement on a real IDA.

48. **The answers were also in a third and a fourth place, and a plugin reload
    is not another plugin (round 89).** Item 47 fixed the two modules that
    register menus; re-reading the whole action API found the same discarded
    answer in two more places, and a way for the fix itself to lie.

    The places: `pyclassinformer_plugin.attach_to_menu_and_toolbar()` threw away
    the answers of `register_action()` and `attach_action_to_menu()`
    ("``\return`` success", kernwin.hpp:5645 and :5752) for the plugin's *only*
    menu entry -- `init()`'s `except` reported an exception, and a ``False``
    simply left the entry missing; `pci_chooser.OnPopup()` threw away the answer
    of `attach_action_to_popup()` (:6088), so a context menu without the export
    entries said nothing unless the call raised.  Both go through
    `ida_compat` now: the entry through `register_menu_action()` (which also
    keeps its label, its tooltip and its icon -- `action_desc_t`'s icon is "an
    optional icon ID to use", :5072), the context menu by reading the ``False``
    into the sentence that already existed.  `create_toolbar()` and
    `attach_action_to_toolbar()` answer success too (:5675, :5779) and stay
    unread on purpose: "a colour, a toolbar: the plugin works without it" is the
    README's own rule, and -- see below -- a reload's toolbar answers ``False``
    for a reason that has nothing to do with failure.

    The lie: item 47's record of "this session registered it" was a set in
    `ida_compat`, and `ida_idaapi.require()` *reloads* what it is given -- "In
    case the module doesn't exist, it 'import's it, and if it does exist,
    'reload()'s it" (py_idaapi.py:60).  `_load_port_actions()` requires
    `pci_port`, which requires `ida_compat` (pci_port.py:107), so every plugin
    reload re-executed that file: the set came back empty while IDA still held
    the six actions, and the plugin reported *its own* menu entries as "another
    action may already be using that name ... It is not in the Edit/Plugins
    menu" -- one true-looking sentence per action, all of them false, on a path
    the plugin documents and supports.  The record now hangs off `ida_kernwin`, the one
    module in this story that is not reloaded, and a reload is silent again.

    Why nobody saw it: the model's `require()` only imported, and its docstring
    even said it reloaded "when the file changed", which the SDK never says.
    It reloads now, like `py_idaapi.py:60`; the tests that double a module the
    plugin requires while running pin them first (`harness.pin_modules()`,
    because the reload re-defines the very functions the test replaced), and two
    tests reload the module under test and expect silence.  This is item 47's
    lesson turned on item 47: a model that answers something the code never
    reads hides the defect, and so does a model that never does what the SDK
    does.

    Tests: `test_utils.TestPluginEntry` (a refused `register_action()` for the
    entry is said in `init()`'s own channel and nothing is left registered; a
    refused attach gives its own sentence and the action is taken back;
    `action_desc_t`'s icon and tooltip are the ones the plugin meant),
    `test_ui.TestExportActions` (a ``False`` from `attach_action_to_popup()` is
    said once, and a reload of `pci_chooser` is silent), `test_port.TestTheMenu`
    (a reload of `pci_port` is silent), `test_ida_9_5_api.TestTheRequireHelper`
    (the model reloads, and binds the module in the caller's globals,
    py_idaapi.py:64).  Items 9.54 and 9.55 of `docs/real-ida-checks.md` are the
    measurement on a real IDA.

    Written down, not fixed: the same survey found `set_dock_pos()`
    (kernwin.hpp:5493) in `pyclassinformer.pyclassinformer` unread -- a docking
    position is cosmetic, and the widget opens either way.

    Round 90 took the rest of that list apart, and two of its sentences were
    wrong.  `jumpto()` was cited as kernwin.hpp:6019, which is the four-argument
    *custom-viewer* form; the one `idc.jumpto` aliases is
    `jumpto(ea_t, int, int)` at :5337 (now §49).  `add_func()` (funcs.hpp:1787)
    is unread, but its *effect* is not: each caller asks `func_start()`
    afterwards and says so when the function was not created
    (`method_classifier` skips the method, `pci_port` counts `no_function`).
    The two `update()` matches were `set.update()` and `dict.update()` on Python
    collections -- the survey matched an attribute *name*, not a `segment_t`.  A
    survey is a net, not an answer.

49. **A double-click that does not move the cursor (round 90).**
    `jumpto()` is "``\return`` success" (kernwin.hpp:5335; the declaration is
    :5337): "Jump to the specified address (::ui_jumpto)", `opnum` -1 is "don't
    change x coord" (:5333) and `uijmp_flags` is a `UIJMP_` flag (:5334).
    `idc.jumpto` is that same function -- one line of assignment,
    `jumpto = ida_kernwin.jumpto` (idc.py:573) -- and the two choosers called it
    and threw the answer away: double-click a row whose address IDA will not
    show, and the cursor did not move and nothing said why.

    Both go through `ida_compat.jump_to()` now, and each chooser says it once per
    database (round 137; the sentence used to live for the whole session): the
    row is clicked again and again, and one sentence is enough
    (`_JUMP_WARNED`, the same rule as the context menu of the list).  The Method
    Classifier still does not jump to a row that has no address of its own --
    BADADDR is not a jump that failed, it is the absence of one.

    The model could not answer ``False`` at all: `jumpto()` recorded the address
    and returned ``True`` from every call, and it was defined in `idc` rather
    than in `ida_kernwin`, where 9.5 has it (`idc.jumpto` being an alias is
    exactly what a `def` scan misses -- §4.33).  It now lives in `ida_kernwin`,
    `idc` aliases it (one function, one list of jumps), it records
    `(ea, opnum, uijmp_flags)` so that a test can pin the two arguments the
    plugin does *not* pass, and `REFUSED_JUMPS` is how a test asks for the other
    answer -- the same shape as round 87's `REFUSED_COMMENTS`.  Those two
    recorded arguments also left the §4.30 list: nothing is undecided about a
    call whose every argument is read.

    Tests: `test_ui.TestChooser` (a refused jump is said once, with the address
    and the reason; a jump that works says nothing), `test_symbols` (the Method
    Classifier tree, the same two), `test_ida_9_5_api.TestTheJump` (the alias,
    both answers, and the two defaults the plugin relies on).  Item 9.56 of
    `docs/real-ida-checks.md` is the measurement on a real IDA.

50. **A structure that was not the structure (round 91).**
    `idc.add_struc_member()` is ":returns: 0 - ok, otherwise error code (one of
    typeinf.TERR_*)" (idc.py:4225), and `_create_struct_legacy()` threw the
    answer away -- every call, every member.  Members are added with offset -1,
    "-1 means to add at the end of the structure" (idc.py:4193), so a refused
    member leaves a hole and every member after it lands at the wrong offset,
    while `get_struc_size()` can still come out equal to the size the parser
    computed: the size check cannot see it, and the RTTI bytes get typed with a
    structure that does not describe them.  The other backend always read its
    answer (`add_udm()`), so the two backends disagreed about what a failed
    member means.

    Now they agree.  A refused member means the structure is not ours: the
    note names the member and the error code, the half-built type is deleted
    (leaving it behind would make the next run find *our own* type with another
    layout and report a "conflict", refusing to type anything at all), and the
    other backend gets its turn.

    The same shape one level up: `set_name()` is "``\retval`` 0 failure"
    (name.hpp:49; the declaration is :51), and
    `RTTICompleteObjectLocator.name_vftable()` broke out of its two-address
    loop on the *attempt* -- so a name IDA refused at the col_ptr (a duplicate, a
    tail byte, a name the database has no room for) left the vftable unnamed
    instead of trying the slot after it.  It reads the name back now, the
    round-80 rule, and only stops when the name is really there.

    Round 100 finished the one that was left alone here: `get_chooser_rows()`
    is "``\\return`` Success" (kernwin.hpp:7460) and
    `get_func_colors.get_chooser_data()` ignored both answers.  The argument for
    leaving it was that a refused `GCRF_ALL` leaves the probe row in the vector,
    the colour of that row is *a* colour, and the built-in colours cover the
    rest.  That is true only by accident: the partial vector is a read that did
    not happen, so the one function that happens to be row 0 of the chooser gets
    its own colour and every other function falls back -- the same run answering
    two different ways depending on which function the query is about.  A
    `False` now answers `None`, which the caller already treats as "no chooser",
    and one line a session says so.  (The append question below is untouched by
    this: it is about a *successful* second call.)

    Tests: `test_ui.TestAChooserTheKernelRefuses` (a refused probe and a
    refused full read both answer `None`, and the row the probe left behind is
    not used), `test_ida_compat.TestCreatingAStruct` (a refused member is named,
    the other backend builds the type, and nothing is left behind when no
    backend can), `test_rtti.TestSingleInheritance` (the second address is
    named when the first is refused).  Item 9.57 of `docs/real-ida-checks.md` is
    the measurement on a real IDA.

51. **Two answers that were only waited for (round 101).**  The self-review
    that produced round 90 and round 100 was "every call whose answer is thrown
    away", run again over the modules the earlier rounds did not touch.  It
    found two, and both are calls whose answer is *the whole point of calling
    them*.

    `auto_wait()` is "Process everything in the queues and return true",
    "``\\return`` false if the user clicked cancel" (auto.hpp:234-238; the
    declaration is :238).  `rtti_parser.parse()` called it five times -- before
    typing, and around each of the two re-applies of the RTTI structures -- for
    its side effect, and threw every answer away.  A Ctrl-Break during the scan
    leaves the queues unemptied; the parser then reads bytes IDA has not typed
    yet, finds fewer classes than the database holds, and prints a summary that
    reads like a complete one.  `ida_compat.wait_for_analysis()` answers
    ``(done, why not)`` now, and one line per run (not per wait, not per
    scanned range -- a run waits once per range) says
    `Warning: the analysis was not completed (…), so the RTTI found in this
    database may be incomplete.`  A raise is the same answer with a different
    reason, and both are named.

    `set_dock_pos()` is "``\\return`` success" (kernwin.hpp:5493; the
    declaration is :5495) and `pyclassinformer.run_pci()` ignored it twice: the
    floating step and the dock-into-the-Functions-window step.  A refused float
    leaves a widget that is not floating, a refused dock leaves it somewhere the
    user did not ask for, and in both cases the tree opened and the run went on
    as if it had been placed -- the round-87 rule, "a failed UI step is said",
    which the two steps above it already followed.  Each now has its own line
    (`could not be made a floating widget` / `could not be docked next to the
    Functions window`), and an exception is still caught by the outer handler
    and named separately, because a raise is not an answered ``False``.

    Tests: `test_rtti.TestAnAnalysisThatDidNotFinish` (a cancelled analysis is
    one line and the parse still answers what it can, a raise names the
    exception, a finished analysis says nothing, and the next run says it
    again), `test_ui.TestOneStepFailing` (a refused float and a refused dock,
    each with the other line absent).  Items 9.67 and 9.68 of
    `docs/real-ida-checks.md` are the measurements on a real IDA.

52. **The bytes that were not typed (round 102).**  Round 91 made
    `_create_struct_legacy()` read the answer of every `add_struc_member()`, and
    round 101 the answers of `auto_wait()` and `set_dock_pos()`.  The one below
    them was still unread, in two layers: `apply_struct()` threw away all three
    answers it gets, and its **seven** call sites threw away *its* answer.

    The three calls stand in a row.  `del_items()` is "``\\return`` true on
    successful operation, otherwise false" (bytes.hpp:811; the declaration is
    :813) and is best-effort: it un-defines whatever the database had at the
    address, with `DELIT_SIMPLE` so that the names IDA itself puts on the RTTI
    structures (`??_R0?AVFoo@@`) survive.  `create_struct()` is `create_data()`
    with `FF_STRUCT` (:1678), "``\\return`` success" (:1612) -- and its fourth
    parameter is named `force` but forces nothing: it is
    `calc_dflags(FF_STRUCT, force)` and `calc_dflags` is
    `f | (force ? FF_COMM : 0)` (:1621), i.e. the only thing it sets is "this
    item has a comment".  The model had called that parameter `use_offsets`, a
    name no header has, and the plugin is right not to pass it at all; passing
    `True` as a "force" would write a comment flag on every RTTI item.
    `apply_tinfo()` "sets the type and tries to convert the item at the
    specified address to conform the type" (typeinf.hpp:2788-2793, declaration
    :2795),
    which is the fallback for a database where the data-side call refuses.

    What the user sees when all three fail is raw bytes where the structures
    should be, and until now nothing else: the parse does not need the types
    (it computes every offset in Python), so the run looked complete.  Now
    `ida_compat.untyped_structures()` keeps one entry per address with the
    answer each call gave, a later attempt that works takes it away again (the
    parser re-applies the whole set at the end of a range, and that second
    attempt is the one that usually works), and `run()` says one line at the
    very end of the run -- its last line, so it is the one left on the screen:

    `Warning: 3 RTTI structures could not be typed in the database (the first
    is RTTIClassHierarchyDescriptor at 0x140003000: create_struct() answered
    False; apply_tinfo() answered False); the listing shows those bytes
    untyped, and the parse itself is unaffected.`

    Tests: `test_ida_compat.TestTypingTheBytes` (the three answers, three
    raises, a later attempt that works, `reset_cache()`, the address order),
    `test_rtti.TestTheStructuresTheDatabaseRefused` (one line per run with the
    count; a clean run says nothing; the singular sentence).  Item 9.69 of
    `docs/real-ida-checks.md` is the measurement on a real IDA.

53. **The entries a reload left behind (round 103).**  A user reported that the
    JSON import entry was not in the menu of the latest version.  The entry was
    registered -- and could still be gone, because the *teardown* of a previous
    load ran last.

    `pci_plugin_t.init()` registers seven actions (`pyclassinformer:execute`,
    the three export ones, the three port ones) and `pci_plugmod_t.__del__()`
    removes all seven.  IDA collects the object of a previous load at any time,
    and a reload is exactly what updating the plugin files does: the new
    `init()` puts the entries in the menu, and then the *old* plugmod is
    garbage-collected and its `__del__` takes them out again.  Nothing failed,
    so nothing was said, and the plugin kept working through its hotkey -- a
    plugin that is loaded and has no entries.  The teardown now asks whose
    entries they are (``_pyclassinformer_entry_owner`` on ``ida_kernwin``, the
    same place ``ida_compat._REGISTRY`` lives and for the same reason (§4.34)),
    and only the load that owns them removes them.

    The same record had a second hole: `detatch_from_menu_and_toolbar()`
    unregistered the action straight through `ida_kernwin`, so the record still
    said "attached".  A reload whose `attach_action_to_menu()` then answered
    ``False`` was told "attached by an earlier load of this plugin"
    (``ida_compat.register_menu_action()``) and stayed out of the menu.  The
    teardown goes through `ida_compat.unregister_menu_action()` now, and
    `ida_compat.menu_action_state()` is the record, readable.

    There is no API to ask whether an action is in a menu -- the action calls
    answer "``\\return`` success" and that is all (`register_action()`,
    kernwin.hpp:5645; `attach_action_to_menu()`, :5752) -- and
    `get_action_label()` (:6235-6240) answers only that the *name* is taken
    (its ``qstring *label`` is a *result* in Python: ``%apply qstring *result {
    qstring *label }``, swig/kernwin.i:14).  So the plugin reports its own
    record, and the user can see which of the two things happened:
    ``report_menu_entries()``, one line per entry, plus the version and the
    directory the plugin was loaded from.

    And the entry is where the user looked for it: the three port entries are
    **also** in the context menu of the result list (import first), next to the
    three export ones -- the window shows the classes, so "import the names"
    belongs there as much as in *Edit/Plugins*, and the load banner says both.

    Tests: `test_ui.TestWhereTheEntriesAre` (the import is first in the context
    menu and all six are attached, a chooser opens without `pci_port`, the
    report says where each entry is and names a missing one, a second load keeps
    the entries, a teardown after an unload is harmless).  Item 9.70 of
    `docs/real-ida-checks.md` is the measurement on a real IDA.

54. **A load takes its own names back, and installs its own handlers (rounds
    104 to 107).**  Round 103 fixed the
    teardown that removed the entries of a *newer* load; the other half of the
    same story is the *registration*.

    `register_action()` is "``\\return`` success" (kernwin.hpp:5645; the
    declaration is :5647) and answers ``False`` for a name somebody holds.  The
    holder can be this plugin's own previous copy: updating the files of a
    plugin is a reload, IDA keeps the old actions registered while the new
    module registers its own, and the session record (``ida_compat._REGISTRY``)
    does not know the old ones -- so the six JSON and export entries were
    reported as refused and never reached the menu, while the old ones stayed
    there, pointing at the old code.  The plugin's own entry had always been
    taken back first (`attach_to_menu_and_toolbar()`); now every name is: when
    the name is not in the record and `register_action()` refuses it,
    `ida_compat.register_menu_action()` unregisters it once and retries, and only
    a *second* refusal is reported ("another action may already be using that
    name"; round 105 added the usual cause and the way out to that sentence --
    "an older copy of PyClassInformer that is still loaded is the usual cause,
    and restarting IDA is the way out", because that is the one case where
    taking the name back does not work).  The names are this plugin's namespace
    -- ``pyclassinformer:`` -- so taking one back is the honest reading; a
    stranger who uses that prefix has a name collision, and the warning says so
    instead of the entry vanishing.

    Round 105 found the other half of that: a name that *is* in the record was
    read as "already registered, nothing to do", and that is wrong for the same
    reason.  A reload re-executes ``pci_chooser`` and ``pci_port``, so
    ``export_action_t`` and ``port_action_t`` are **new classes** afterwards --
    and the six handlers the previous copy registered are instances of the old
    ones, with the old ``activate()`` body.  An updated copy therefore kept
    running the old handlers from its entries: the code that was updated was
    not the code the menu ran.  The name is now taken back and registered
    again in every case where ``register_action()`` answers ``False``, whether
    the record holds the name or not, so the handlers, the labels and the icons
    are the ones the modules load now.  The plugin's own entry always did this
    (`attach_to_menu_and_toolbar()` unregisters first); the six now do too.

    Round 106 removed the last assumption from that take-back.  It used a bare
    `unregister_action()`, whose whole documentation is "Delete a
    previously-registered action" (:5653) -- it does **not** say that the menu
    item goes with it, and taking an item down is a call of its own,
    `detach_action_from_menu()`, "``\\return`` success" (:5763).  Whether a real
    IDA drops the entry when the action is deleted is therefore unknown, and if
    it did not, re-attaching the same name would either fail or, worse, add a
    second item for one action -- an *Edit/Plugins* that grows by seven entries
    per reload.  The take-back now calls `unregister_menu_action()`, which
    detaches first (the same call the plugin's own entry has always used), so
    the entries cannot double whether or not IDA takes the old item down.  In
    the one case the detach cannot help -- an IDA that will not give the name
    back, where the old item goes down and the new one cannot be registered --
    all seven are missing together and the warning says to restart IDA; an old
    item left behind would be worse, since its handler belongs to the copy that
    is being replaced.

    The same round put the plugin's *menu* text in that namespace as well: the
    entry was labelled with the plugin's comment, "Yet Another RTTI Parser",
    while the six others start with "PyClassInformer: ", so a person scanning
    *Edit/Plugins* for the plugin's name found six entries and not the seventh;
    it is `PyClassInformer: Yet Another RTTI Parser` now
    (`pci_plugin_t.menu_label`), and the plugin's `comment` -- what IDA's own
    plugin list shows -- is unchanged.

    Where an item lands is all the header says: the seven pass
    `SETMENU_APP`, "add menu item after the specified path" (kernwin.hpp:139),
    and the note above the group adds that a null menu path appends to the end
    (kernwin.hpp:133-135).  Nothing there sorts, and round 107 removed the
    sentence that claimed IDA sorts a submenu by label: what was written was a
    guess about the UI dressed as a fact about the API.  The entries are
    appended in registration order -- plugin, the three port ones, the three
    exports -- and whether a real *Edit/Plugins* then sorts them is something
    nobody has watched: row 9.70 of `docs/real-ida-checks.md` now asks for it,
    because the common prefix is the part that does not depend on the answer.

    Tests: `test_ui.TestWhereTheEntriesAre` (a name an older copy left behind is
    taken back silently and all seven are attached; a name that stays refused is
    reported; a reload replaces all seven handler *objects*, and the new ones
    are instances of the classes the modules just defined; the context menu of
    the window the old copy opened still lists six live names; a reload leaves
    one item per action even on an IDA that keeps the old item and adds another
    -- the model's `unregister_action()` is patched for that test to *keep* the
    attachment), and
    `test_utils.TestPluginEntry` (the label is the menu text).  Items 9.71 and
    9.72 of `docs/real-ida-checks.md` are the measurements on a real IDA.

55. **The banner says what is there, not what should be (round 108).**  Round
    103 answered "where is the import entry?" with a line at every load: "The
    JSON entries (import, preview, save) are in Edit/Plugins and in the
    right-click menu of the result list."  It was printed **before** anything
    was registered, so an installation that had copied `pyclassinformer_plugin.py`
    without the `pyclassinformer` folder -- the mistake the README warns about
    twice -- read that sentence directly below
    `could not add the export/port actions: No module named
    'pyclassinformer.pci_port'`: the banner asserted what the line above it had
    just denied.  The same held for an IDA that refused a name.

    The sentence is now printed after the registration attempts, and only when
    the record says all seven are attached; otherwise it says `Only N of the 7
    entries are in Edit/Plugins: the Output window above says what IDA
    answered, and report_menu_entries() lists them.`

    Counting the entries that `_menu_entries()` returns was not enough to catch
    this: a module that will not import contributes no entries at all, so
    "all of the named ones are attached" was true with six entries missing --
    the second half of the same mistake.  `_menu_entries()` now records what it
    could not import (``_IMPORT_FAILURES``), the banner compares the count with
    ``ENTRY_COUNT`` (7: the plugin's own, three port ones, three export ones),
    and `report_menu_entries()` prints a line per module that would not import,
    with the question the user needs ("is the pyclassinformer folder next to
    pyclassinformer_plugin.py, and complete?").  The report's closing line about
    the right-click menu is only printed when nothing failed, since that menu
    would be missing exactly the same entries.

    Tests: `test_ui.TestWhereTheEntriesAre` (the banner says `Only 4 of the 7`
    when three registrations are refused; a module that will not import is
    named by the report, and the right-click sentence is not printed).

56. **Ask IDA, not only the record -- and say which copy and which IDA (round
    109).**  The report of round 103 answered from the session record alone: what
    this session registered and attached.  The record cannot see two things a
    user with a missing entry needs: whether IDA still has the action at all,
    and which *copy* answered.

    The first has an API, and it is the only question IDA can answer about an
    action: `get_action_label()` takes the label as an out parameter and is
    "``\\return`` success" (:6235-6240); in Python the SWIG
    `%apply qstring *result { qstring *label }` (swig/kernwin.i:14) turns it into
    a result, so the call is `ida_kernwin.get_action_label(name)` and it answers
    ``None`` for a name IDA does not have.  The report asks it for every entry
    now, and says so when the record and IDA disagree:

    - `(IDA has no action by that name)` -- the record says this session
      registered it, IDA says it has nothing under that name: the name was
      unregistered behind the plugin's back, which is a missing entry that the
      record alone would have reported as "in the menu".
    - `(IDA's label is '...')` -- the name exists with a *different* label, which
      means a different copy of the plugin registered it.  That is how an old
      copy, the first thing to rule out, shows itself.

    ``action_label_in_ida()`` answers ``False`` -- not ``None`` -- when the IDA
    has no `get_action_label()` at all (7.x), so an old IDA is not read as seven
    missing entries; the banner counts a name as there only when both the record
    and IDA agree.

    The answer is normalised because the published SDK has the `%apply` and not
    the typemap behind it (swig/kernwin.i:14 is the request; the `result`
    typemap is not shipped): a refusal may come back as ``None`` **or** as an
    empty string, and a build without the typemap would answer the C++ ``bool``.
    ``""``, ``None`` and ``False`` are all "no such action"; ``True`` is "IDA has
    it, the label could not be read" -- counted as present and never printed as
    a label; a string is the label.  Reading only ``None`` would have made the
    whole note a no-op on a build whose typemap answers ``""``, which is the
    kind of assumption this document exists to avoid.

    The second is not an API question: the report's second line is now
    `IDA <kernel version>, plugin file <path> (<date>)`, from
    `get_kernel_version()` (kernwin.hpp:1424) and the module's own `__file__`, so a report
    pasted into an issue says which build is running and when it was written.
    The date may be unreadable (a zip, a network share); that is said in the
    line rather than raised.

    Tests: `test_ui.TestWhereTheEntriesAre` (the two lines; a name IDA dropped is
    reported and a reload puts it back; a different label is shown; an IDA
    without the call says nothing extra; the date line never raises).

57. **A load puts back what a teardown took out while it ran (round 111).**  A
    screenshot settled two rounds of guessing: *Edit/Plugins* showed the
    plugin's own entry (the automatic one, "PyClassInformer", Alt+Shift+L) and
    the three *Export RTTI report...* entries, and **not** the plugin's action
    entry nor the three port ones -- three of seven.

    That is the shape of the round-103 bug seen from the other side.  A copy
    written before the owner record removes all seven entries from its own
    `term()`/`__del__`; IDA collects that object at an arbitrary moment, and
    when it is collected *during* the new `init()`, the entries registered
    before that moment are taken out and the ones registered after it survive.
    The three exports are registered last, which is why they were the three that
    stayed.

    Round 103's owner record stops a *new* copy's teardown from doing that, but
    it cannot stop an old copy's: that copy does not know about the record.
    So a load now finishes by asking which entries are not attached
    (`missing_entries()`) and, if any, running the three registration steps
    again (`put_the_entries_back()`, up to three passes, since the teardown can
    land anywhere in the load).  Every step is idempotent: a name this session
    holds is taken back and registered again.  (This paragraph said "an attached
    entry is left alone ... so the pass costs three calls when something is
    wrong and nothing when it is not", and neither was true; item 59 measured
    what it really cost and fixed it.)

    What it says is as important as what it does: `N of the 7 entries had been
    taken out while this load was running ... they are back now` when the pass
    worked, and `... and N of them could not be put back; the Output window
    above says what IDA answered` when it did not -- the banner of round 108
    then says `Only N of the 7`, so no line claims an entry that is not there.
    A load that had nothing to repair says nothing.

    Tests: `test_ui.TestWhereTheEntriesAre` (an old copy's teardown during the
    load is repaired and said; a teardown that keeps taking an entry out is said
    to have left it out, and the banner stops claiming it; a normal load has
    nothing to repair).

58. **The repair asks IDA, and asks again a second later (round 112).**  Item
    57 told a load to put back the entries a teardown took out while it ran; a
    second screenshot showed that the repair had done nothing at all -- the
    menu still had three of seven, and the Output window said nothing about it.

    It asked the session's *record* (`menu_action_state()`), and a copy of the
    plugin can take the entries down without the record hearing about it.  The
    teardown of a copy written before round 103 calls
    `ida_kernwin.detach_action_from_menu()` and
    `ida_kernwin.unregister_action()` directly (that is the code of
    `9589774^`), so the record goes on saying "attached" about a name IDA no
    longer has.  Round 111's own test could not fail, because the thief it used
    was `unregister_menu_action()` -- the one function that does clear the
    record.  Run against the round-111 code, a teardown of that kind leaves
    `missing_entries()` answering `[]` and `put_the_entries_back()` answering
    `0`: three entries in the menu, and nothing said.

    Two questions are asked now (`ida_compat.entry_is_there()`): the record,
    *and* IDA (`action_label_in_ida()`, kernwin.hpp:6235-6240).  A name IDA
    still has is the most that can be asked of it -- no call answers "is this
    action in a menu" -- and it is the same pair `report_menu_entries()` prints.
    The banner of round 108 uses that predicate too, so a count can no longer
    include an entry the menu does not have.

    The second hole is *when*: nothing says when IDA collects the object of an
    older copy.  If it is after `init()` has returned, the repair at the end of
    `init()` has already run and nobody would ever notice.  So a timer looks
    again, once a second for ten seconds -- `register_timer()`, whose callback
    "is executed in the context of the main thread" (kernwin.hpp:5586) and
    which is GUI-only: "in headless builds (idalib/idat) registration fails and
    nullptr is returned" (:5576), so a `None` timer is a text-mode IDA and not
    an error.  Its `interval_ms` is milliseconds (:5580), the callback "can
    return -1 to unregister the timer" (:5581), and the whole pattern is the
    SDK's own `examples/ui/register_timer.py`.  The IDAPython wrapper
    answers `None` for a callback that is not callable, and on an exception it
    prints "Exception in timer callback. This timer will be unregistered."
    (pywraps/py_kernwin.hpp:54) and drops the timer -- so the callback catches
    its own exceptions and says what failed.

    What stops it: the teardown of its own load (`term()`; a pending tick must
    not put entries back for a plugin the user has just unloaded), a newer load
    owning the entries (the round-103 record), an entry IDA will not give back
    (one sentence, not ten), and its tenth look.  It holds its plugin by weak
    reference: IDA keeps the callback alive, and a strong reference would keep
    the object of a finished load alive -- and, with `self.watch` on the other
    side, make a cycle the collector may break at any moment, running that
    load's `__del__` over a menu that belongs to a newer one.  `term()` itself
    now happens once, because `__del__` calls it a second time, later.

    Two calls in the same file are now named here for the first time, because
    round 112 also taught `tools/sdk_check.py` to sweep the plugin file itself
    (`plugin_sources()`, the file IDA loads, not only the package's modules):
    `unregister_timer()`, "GUI-only: in headless builds (idalib/idat) this
    always returns false" (kernwin.hpp:5595-5598, which is why a text-mode IDA
    is not told anything about a missing timer), and
    `detach_action_from_toolbar()`, the first step of a teardown (:5789-5798,
    whose answer no caller reads -- the toolbar is cosmetic).

    What is still not answerable: a name IDA still has whose menu item is gone
    (a `detach_action_from_menu()` without an `unregister_action()`) looks
    present to both questions.  Only a forced detach-and-attach of every entry
    would cover that, and it would move entries that are already in place in a
    menu the user may be looking at, so it is not done.

    Tests: `test_ui.TestWhereTheEntriesAre` (the pre-103 thief is seen and
    repaired, at the end of `init()` and in the middle of it; a teardown after
    the load is repaired by the watch and said; one it cannot repair is said
    once and the watch stops; the watch stops for a teardown, for a newer load
    and after its looks; a text-mode IDA has no watch; a failing watch says what
    failed; a second teardown does nothing).

59. **The repair stopped being a rebuild (round 113).**  Item 57 said "the pass
    costs three calls when something is wrong and nothing when it is not", and
    neither half was true.  `put_the_entries_back()` computed the missing count
    *once*, before the loop, so every load that had lost anything ran all three
    passes: measured on one lost *export* entry, the three steps were called three
    times each and `detach_action_from_menu()` 38 times -- every entry, three times,
    taken down and registered again.  A repair that runs a second after the load
    (item 58) can do that while the user is looking at *Edit/Plugins*.

    Measured again after the change, one lost entry: 1 + 1 + 1 step calls and
    0 detaches (the name is gone, so `register_action()` answers `True` and
    nothing has to be taken back).  Four lost: one pass, one detach -- the
    plugin's own entry always takes its name back before registering it
    (`attach_to_menu_and_toolbar()`) -- and no step at all when nothing is
    missing.

    What changed:

    * the passes are *up to* three.  After each one the missing names are asked
      again, and a pass that leaves the same count as it found ends the repair:
      an entry IDA will not give back will not come back on the third try
      either.
    * only the names that are missing are registered.  Each step takes an
      `only` set, and the repair does *not* use the load's steps
      (`_load_export_actions()`, `_load_port_actions()`): those `require()` the
      module, and a reload re-runs its import-time registration -- all three
      entries, whether or not they were the ones that were gone.  The repair
      uses `_put_back_export_actions()` and `_put_back_port_actions()`, plain
      imports of modules the load has already reloaded, with the set
      (`register_export_actions(register=True, only={...})`, pci_chooser.py:71;
      the port twin at pci_port.py:2920).
    * a step that raises is said once per distinct failure, not once per pass,
      and it stops neither the other steps nor the next pass.
    * `pci_plugmod_t.__del__` no longer raises.  It runs while IDA shuts down,
      when `ida_kernwin` itself may already be half gone, and a destructor that
      raises prints "Exception ignored in" instead of doing its work.

    One exception to item 58's "two questions are asked now", and it is IDA
    7.x: `get_action_label()` does not exist there
    (`ida_compat.action_label_in_ida()` answers `False`, item 56), so the record
    is the only question and a name lost behind its back is invisible.  The
    check is not wrong on 7.x, it is weaker -- said here rather than left to be
    discovered.

    Tests: `test_ui.TestWhereTheEntriesAre`: one lost entry costs one
    registration and touches no other name; a repair that worked stops after one
    pass; a pass that does not help ends the repair; nothing missing is no work
    at all; a failing step is said once and the others still run; a destructor
    does not raise.

60. **The load says which copy it is, and names what is missing (round 114).**
    Three rounds of this menu (109, 111-113) ended the same way: a screenshot
    with three of seven entries in *Edit/Plugins*, and no way to tell from it
    *which copy of the plugin* had drawn that menu or *which entries* the code
    had failed to register.  A count ("Only 4 of the 7") is not enough to tell
    "the entry was never registered" from "IDA does not have it any more", and
    the banner was the only thing the Output window carried.

    Two additions, both about the answer rather than the repair:

    * the load prints one line that identifies it --
      `[PyClassInformer] version 1.1, <file> (<date>), IDA <kernel>` --
      from the same helper `report_menu_entries()` uses
      (`_identity_line()`), so a screenshot of the Output window now says
      whether the copy that is running is the one that was installed
      (`get_kernel_version()`, kernwin.hpp:1424);
    * the banner names the entries that are not there, with the answer each one
      gave: `pyclassinformer:execute (IDA has no action by that name)`,
      `... (registered, but not in the menu)`, `... (not registered)` -- the
      two questions of item 58, per entry, instead of a count.

    And a third, for a session that is *already running*: `repair_menu()`, a
    console call,

        import pyclassinformer_plugin as plugin; plugin.repair_menu()

    runs the repair of item 59 on demand and prints what it found, what came
    back, and what did not with its reason.  It reaches this session's plugin
    object through a handle the load leaves on `ida_kernwin`
    (`_PLUGIN_OBJECT`, the reason `_OWNER` lives there too: a reload replaces
    the module that made the object).  It is the same `put_the_entries_back()`
    the load and the watch use, so it cannot say anything the automatic repair
    would not -- but it can be run after the watch has stopped looking, and it
    answers in one paste.

    What has *not* changed, and is the honest state of this: which of the seven
    entries a real IDA 9.5 drops, and when, is still unmeasured here
    (`docs/real-ida-checks.md` 9.67-9.73).  Rounds 111-113 each repaired a
    mechanism that could have done it; none of them was confirmed by the
    environment that showed the symptom, and this round is the one that makes
    the next report conclusive rather than another hypothesis.

    Tests: `test_ui.TestWhereTheEntriesAre` (the load names its copy; the
    banner names the missing entries and the reason each gave, both reasons;
    `repair_menu()` repairs, reports what stays out, says when there is nothing
    to repair and when no load has happened).

61. **A menu item is not its action: write the menu again (round 115).**  The
    paste of round 114 settled two things and left one: the load runs the
    installed file (`C:\...\IDA_9.5\plugins\pyclassinformer_plugin.py`) in
    IDA 9.5, and its banner takes the "all seven" path -- `entry_is_there()` is
    `True` for every entry, which means the record says registered *and*
    attached and `get_action_label()` answered a label for all seven.  Three of
    them are not in *Edit/Plugins*.

    That state is not a contradiction the SDK can resolve: `attach_action_to_menu()`
    returns "success" (kernwin.hpp:5752, the declaration is :5754) and nothing
    in the SDK says a `True` puts an item on the screen; `get_action_label()`
    answers only that the *name* is taken (:6235-6240); and there is no call
    that asks whether an action is in a menu.  Round 112-114 asked better
    questions about a state that cannot be read.  What can be *written* is the
    menu, so it is written again, once per load and on demand:

    * `ida_compat.attach_to_menu_again(name, path, flags)` -- `detach_action_from_menu()`
      (":5763 title, ``\return`` success :5766, declaration :5768) and then
      `attach_action_to_menu()`, each wrapped on its own, returning both answers
      (`True`, `False`, or `None` for a call that raised);
    * `pci_plugin_t.attach_the_entries_again()` -- the same for all seven, with
      the detach *first* (an attach without it would add a second item wherever
      the first one still is), skipping a name IDA has no action for;
    * the load prints `[PyClassInformer] the 7 entries were detached from the
      menu and attached again: IDA answered True for every one.` -- or names the
      ones whose attach answered `False`, with both answers, which is the line
      the next report needs.  `repair_menu()` says the same in a session that is
      already running, whether or not it had anything to repair.

    The record follows the answers, but only where the evidence is: a `False`
    attach *after* a `True` detach is an entry that is out and not back, so the
    record drops it and the banner says so; a `False` attach after a refused or
    raising detach is not evidence of anything -- an attach of a pair that is
    already attached is a refusal too, and the SDK does not say which of the two
    a `False` is -- so the record is left alone.

    What has not changed: which of the seven a real IDA 9.5 drops is still
    unmeasured here.  This round makes the menu be written again in the state
    that has no other symptom, and makes the answers of the fourteen calls
    visible; if a real IDA refuses one, the line names it
    (`docs/real-ida-checks.md` row 9.75).

    Tests: `test_ui.TestWhereTheEntriesAre` -- the load detaches and attaches
    all seven; the detach comes before the attach for each one; an entry IDA
    will not attach again is named and the banner stops claiming it; a detach
    that raises does not stop the attach and is not read as an absent entry;
    `repair_menu()` writes the menu again when nothing is missing; a name IDA
    has no action for is not attempted.

62. **The Edit and Plugins submenus are not to be changed -- and the plugin
    changed them (round 116).**  The paste of round 115 and the menu beside it
    closed the circle: `the 7 entries were detached from the menu and attached
    again: IDA answered True for every one` -- all fourteen answers of
    `detach_action_from_menu()` and `attach_action_to_menu()` -- while *Edit >
    Plugins* held three of the seven.  Both halves were true at once, and the
    reason is in the header all along:

    > The note on `attach_action_to_menu()`, kernwin.hpp:5739-5741:
    > "You should not change top level menu, or the Edit,Plugins submenus."

    and, in the same note, what happens to an item attached elsewhere:
    "ida might destroy your menu item if you do it elsewhere".

    Rounds 109-115 kept asking better questions about a state that was already
    documented as unsupported: this plugin put all seven entries into
    `Edit/Plugins/`, IDA accepted every call and answered "success", and it is
    entitled to drop those items -- which is exactly what the reader saw.
    Nothing in the *call* was wrong; the *place* was.

    So the seven entries moved to a menu this plugin creates:

    * `ida_compat.create_the_menu()` -- `create_menu(name, label, near)`, whose
      name "must be unique" (kernwin.hpp:5716), label and insertion point are
      documented at :5717-5718, and which returns "success" (kernwin.hpp:5719,
      the declaration is :5720).  A top-level menu, and ``menupath="View"``
      names an existing menu, which IDA resolves "by its name" and then inserts
      the new menu in the menubar **before** it (kernwin.hpp:5699-5701) -- a
      real IDA 9.5 drew *PyClassInformer* between *Search* and *View*
      (docs/real-ida-checks.md 9.78), the same shape as the SDK's own example
      (`plugins/idapython/examples/ui/misc/add_menus.py:22`, which attaches into
      it with the menu label as the path, :52-63).  A `False` is the previous
      load's menu and is not an error -- a reload is how this plugin is
      updated;
    * `ida_compat.MENU_NAME` / `MENU_LABEL` / `MENU_PATH` -- one place that says
      where the entries go; `pci_port.MENU_PATH` and `pci_chooser.MENU_PATH` are
      that constant now, and so is `pci_plugin_t.menu_path`;
    * `ida_compat.delete_the_menu()` -- `delete_menu()`
      (kernwin.hpp:5731, the declaration is :5732), called from the teardown
      that owns the entries, because a menu nobody owns is a menu of dead
      entries.

    And the round added the one witness the action API does not have:
    `qtutils.menus_holding(prefix)` reads the Qt menus (`QMenu.actions()`) and
    returns every menu that holds an item starting with the prefix, with its
    item texts -- `None` when there is no Qt to ask (idalib, text mode), which is
    reported as "not read", never as "empty".  `report_menu_entries()` and
    `repair_menu()` print it, so "is the item *drawn*" is now answered by the
    menu instead of guessed from a `True`:

    ```
    [PyClassInformer] what IDA's menus hold now (read from Qt):
      Plugins: PyClassInformer | PyClassInformer: Export RTTI report as JSON... | ...
    [PyClassInformer] 3 of the 7 labels are in a menu text for text; the other 4 are not: ...
    ```

    What is still unmeasured: whether the seven entries stay in the new menu on a
    real IDA 9.5 (`docs/real-ida-checks.md` row 9.76).  The note says IDA *may*
    destroy an item attached to the Edit/Plugins submenus; it says nothing about
    a menu the plugin created itself, which is why this is the place to be.

    Tests: `test_ui` -- the menu is created before anything is attached into it,
    the entries are attached to `PyClassInformer/`, the teardown deletes it, a
    reload's `False` says nothing, and the report reads the menu when Qt is there
    (`test_qtutils.TestTheMenuWalk` covers the walk: the menu found by an item,
    an unreadable menu skipped, two wrappers of one menu, no Qt, no application).

63. **The load reads the menus, and says what `create_menu()` answered (round
    117).**  Round 116 moved the seven entries out of *Edit/Plugins* into a menu
    of the plugin's own, and the next screenshot showed the first half working:
    *Edit > Plugins* no longer holds a single `PyClassInformer:` item (only IDA's
    own entry for the plugin, with its hotkey).  What the screenshot could not
    show is the menu bar -- and the entry point of `report_menu_entries()`, which
    is where the Qt block of round 116 lives, was a console command nobody had
    run yet.  So the load says it now:

    * `say_what_the_menu_holds()` runs at the end of `init()`, right after the
      re-attach of round 115 and before the banner, so the Output window of an
      ordinary load carries the menus and the labels they hold -- the paste is
      the measurement;
    * the answer of the *first* `create_menu()` of the session is kept on
      `ida_kernwin` (`_MENU_ANSWER`, for the reason `_OWNER` lives there) and
      printed as `create_menu() answered True` / `False`.  The later calls of a
      load answer `False` because the menu this load just made is there, which
      says nothing, so only the first answer is kept;
    * `qtutils.menus_holding()` now returns a menu whose *title* starts with the
      prefix even when it holds no item, and the report prints it as
      `PyClassInformer: (no items)`.  "The menu exists and is empty" and "the menu
      was never made" are different states, and the filter on the item texts of
      round 116 could not tell them apart.

    What the three readings mean, and the reason each is in the output:

    * `create_menu() answered True` and `PyClassInformer: (no items)` -- the menu
      is there, `attach_action_to_menu()` answered `True` for all seven, and no
      item is drawn: then the *path* is what IDA does not resolve as this plugin
      reads it (`PyClassInformer/` against the plain label the SDK's example
      passes, ``plugins/idapython/examples/ui/misc/add_menus.py:52-63``), and the
      next round changes the form of the path, not the place;
    * `create_menu() answered False` on a fresh start, and no menu with that
      title in the list -- then the name was taken by something else, and the
      entries were attached into a menu that never existed;
    * the menu listed with `create_menu() answered True` and all seven texts --
      then round 116 fixed it, and the entries are where the README says.

    Unmeasured until the paste arrives: which of the three it is.  The row to
    write it down in is `docs/real-ida-checks.md` 9.77.

    Tests: `test_ui` -- the load reads the menus and says what `create_menu()`
    answered, an empty menu of ours is said as empty with `0 of the 7 labels`,
    and the report keeps saying it; `test_qtutils` -- a menu with our title and no
    items is returned, while a menu with neither is not.

64. **The menu, checked against all three statements the SDK makes (round
    118).**  Round 116 moved the entries; round 117 made the load say what IDA
    holds; a real IDA 9.5 then drew the menu -- so this round asked the other
    question: is *our* description of it right, or does it only look right
    because it happens to work?  Three sources exist in the SDK tree, and every
    claim below was checked against each of them:

    * `include/kernwin.hpp` -- `create_menu()` kernwin.hpp:5695-5719 (the
      declaration at kernwin.hpp:5720), `delete_menu()` kernwin.hpp:5729-5735,
      the note on `attach_action_to_menu()` kernwin.hpp:5739-5741 and its
      `menupath` rules kernwin.hpp:5742-5752 (declaration kernwin.hpp:5754), the
      `SETMENU_*` block kernwin.hpp:131-140;
    * `plugins/idapython/examples/ui/misc/add_menus.py` -- the top-level menu
      at add_menus.py:22, the submenu at add_menus.py:23, the attach loop at
      add_menus.py:52-63;
    * `plugins/idapython/apidoc/ida_kernwin.py` -- the Python-level docstrings.
      **It says nothing about any of these calls** (624 lines; the only
      `SETMENU_` mention is the `flags` of
      `attach_dynamic_action_to_popup()`, ida_kernwin.py:408).  So the header is the only
      authority here, and that is worth knowing before trusting a Python-side
      impression of what the calls mean.

    What the cross-check found, and what it changed:

    * **The menu goes *before* the menu it names, not after.**  "First, IDA will
      try and resolve the corresponding menu by its name. If such an existing
      menu is found and is present in the menubar, then the new menu will be
      inserted in the menubar before it" (kernwin.hpp:5699-5701).  The docstring
      of `create_the_menu()`, item 62, row 9.76, the README and a test all said
      *after* *View* -- an assumption nothing said, and a real IDA 9.5 put
      *PyClassInformer* between *Search* and *View* (row 9.78).  All five now say
      *before*, with the citation.  The example's `"View"`
      (add_menus.py:22) is the same string we pass, which is what makes the header's "by its name" apply to
      us at all;
    * **`SETMENU_APP` is "add menu item after the specified path"**
      (kernwin.hpp:139), not
      "append to the end of the menu"; the comment in `pci_port.py` /
      `pci_chooser.py` / `pci_plugin_t` already quoted it right, and the field
      note that said otherwise is not in the tree.  With a path ending in `/`
      ("the menu itself") "after" is the end of that menu, which is the order a
      real IDA drew (row 9.78);
    * **The path form differs from the example's, on purpose.**  For its
      top-level menu the example attaches with the plain label
      (``add_menus.py:52-63``, `"Custom menu"`, `SETMENU_INS`); this plugin
      attaches with `"PyClassInformer/"` and `SETMENU_APP`, which is the
      *submenu* form the example itself uses for `"View/Custom submenu/"`.  Both
      are the trailing-slash convention of kernwin.hpp:5707-5714 and the prefix
      rule of kernwin.hpp:5745; ours is the one a real 9.5 was measured with, so
      it stays.  This is
      recorded as a difference, not as support for changing a path that draws
      all seven entries;
    * **"You should not change top level menu, or the Edit,Plugins submenus"**
      (kernwin.hpp:5739-5741) still names *top level* menus, and the menu this plugin makes
      *is* top level.  The reading taken here is that the note lists IDA's own
      menus -- the sentence continues "If you want to modify the debugger menu,
      do it at the ui_debugger_menu_change event (ida might destroy your menu
      item if you do it elsewhere)", and both sentences are about menus IDA
      builds and rebuilds.  A menu made by `create_menu()` exists to be filled
      (the example does exactly that, add_menus.py:22 + add_menus.py:52-63),
      and 9.5 drew all seven
      (row 9.78).  The header does not spell out "IDA's own", so this is marked
      as the reading the evidence supports, not as a sentence that says it;
    * **`delete_menu()` has no note about attached items**
      (kernwin.hpp:5729-5735).  The
      teardown detaches and unregisters the seven first, then deletes the menu,
      so the order never depends on what an undocumented `delete_menu()` would
      do with a full menu.  Not measured in a real IDA: a teardown at exit
      cannot be seen, and a reload's is checked by row 9.78 (b).

    Unmeasured, and said so: that a *reload* in a real 9.5 leaves one menu with
    each entry once (`delete_menu()` at teardown, `create_menu()` at the next
    load, which then answers `False` because the menu is there).  The mock
    covers the sequence; row 9.78 (b) is where a person writes down the real
    answer.

    Tests: `test_ui` -- the seven labels are distinct and each starts with the
    menu label followed by `:`, which is the string the Qt probe of round 116
    searches for, and `MENU_PATH` is that label plus `/`; the docstring of
    `test_the_load_creates_its_own_menu` now states the *before* rule and cites
    kernwin.hpp:5699-5701.

65. **Every sentence, and the test that names it (round 119).**  Rounds 1-118
    checked the *calls*; this round asked the same question of the *words*.  A
    message is a claim like any other -- "Nothing to export: run PyClassInformer
    first" is the whole of what the export entry says when it does nothing -- and
    a sentence nobody asserts is a sentence that can rot with every test green.

    The walk: every ``print()`` and ``msg()`` call in ``pyclassinformer_plugin.py``
    and under ``pyclassinformer/`` whose text is a constant (through ``%``,
    ``.format()`` and f-strings) is one sentence: **112** of them.  Each is split
    at the values it fills in, and a sentence counts as *named* when a prefix of
    one of its value-free runs, letters only and at least twelve of them, appears
    in ``tests/``.

    * **78** of the 112 were named before this round;
    * **89** are named now.  The round added **24 tests**: 21 in the new
      ``tests/test_the_sentences.py``, two for the two ``create_struct()`` /
      ``parse_bca()`` failures in ``test_rtti.py``, one for a refused struct
      member in ``test_ida_compat.py``;
    * **eight code lines that no test had ever executed** now run: the two
      ``except`` lines of ``init()`` (``pyclassinformer_plugin.py:832`` and
      ``:842``), the note of a session without ``ida_dirtree``
      (``pci_config.py:142``), the three folder sentences
      (``method_classifier.py:168``, ``:179`` and ``:388``), and the two
      structure failures (``msvc_rtti.py:1010`` and ``:1922``).  Coverage went
      from 374 missed statements to 355 at 5381, still 93 % of the whole.

    What the walk cannot see, and what round 122 found: the three sentences of
    ``refusal_sentence()``.  That function builds the sentence and one
    ``print()`` splices it in, so the walk -- which reads the *text of the print
    call* -- counts none of them: ``too_long`` (a name past ``MAXNAMELEN``),
    ``not_a_name`` (the characters ``ida.cfg`` refuses) and ``other_signature``
    (round 121).  All three are quoted in ``tests/test_the_sentences.py``, in a
    class of their own, and asserted to be three different sentences.  So the
    audited total is **115** sentences, **92** of them named, and the 23 below
    still explained rather than tested.

    What the walk still lists, said plainly rather than smoothed over -- **23**
    sentences:

    * twelve are *not sentences*: format skeletons with no words of their own
      (``"[PyClassInformer] %s"``, ``"%s: %s"``, ``"%-14s %-62s %s"``, the banner's
      ``"############### %s (%s) ###############"``, ``"Warning: {}"``, ``"at {}"``)
      and the two one-word answers ``Starting`` / ``Canceled`` / ``Done``;
    * nine are sentences a test *does* quote with a value inside them, which a
      word match cannot see: the two repair banners of ``pyclassinformer_plugin.py``
      ``:622`` / ``:627``, the identity line ``:272``, ``lib_classes_checker.py:56``,
      ``pci_port.py:1395`` and ``:2013`` -- ``grep`` finds their text in ``tests/``,
      and ``:1138`` / ``:2013`` are spelled out in the port tests;
    * **two** are quoted by nothing and can only be reached with a crafted
      binary: ``msvc_rtti.py:1432`` (a base class array whose paths list is empty
      for an offset) and ``pci_utils.py:533`` (a class name longer than the 8192
      bytes ``get_strlit()`` reads).  Both are warnings about a damaged input, so
      the input has to be damaged to reach them -- recorded here instead of
      claimed as tested.

    Nothing in the code changed for this: no sentence was wrong, and none was
    rewritten.  What changed is that 24 of them are now read by a test, and the
    23 above have a reason written next to them.

    **Round 123 made this a script** (item 69, ``tools/sentences.py``): the walk
    above was run by hand, and its three numbers cannot be reproduced from the
    rule it wrote down -- the rule reads as 75 or as 95 of the same 112.  The
    script states one reading, prints the sentences it cannot see (20 *partly*,
    17 with no twelve letters in a test, each explained), and refuses to let one
    go unexplained.  Its numbers are the ones that count; the 112, 89 and 23
    above are kept as what round 119 reported, not as a measurement anybody can
    repeat.

66. **The features, one row each, and what proves them (round 120).**  The
    rounds above say what the *calls* do; this is the other direction -- every
    feature a person can use, where it is entered, and what stands behind it.
    Built by walking the entry points (``pyclassinformer_plugin.py``), the
    options (``pyclassinformer/pci_config.py``) and the README's own list, and
    then checking each against the tests.  **Sixteen features, none without
    evidence, and two without a real IDA answer** -- the last column names the
    section of ``docs/real-ida-checks.md`` that would prove it, not that it is
    proven:

    | # | Feature | Entered from | Proven by | Real IDA |
    |---|---|---|---|---|
    | 1 | the options dialog, and the config it builds | the plugin's menu entry (``run_pci()`` asks first) | ``test_utils.TestOptions`` (15: the defaults, form vs options, the documentation table, every control reaching the config, every option left at a non-default by some test) | 6.4 |
    | 2 | the five RTTI structures, registered and typed | the run | ``test_rtti``, ``test_ida_compat``, ``test_ida_9_5_api`` | 1.1-1.3 |
    | 3 | find the vftables, the class names, the hierarchy, the methods | the run (``alldata`` picks the search area) | ``test_rtti``, ``test_facts``, ``test_inheritance``, ``test_search_area`` | 2.1-2.5 |
    | 4 | vftables only a symbol names (a PDB, no RTTI) | ``pdbsyms`` | ``test_symbols`` | 3.1-3.2, 5.1-5.8 |
    | 5 | the hierarchy the database's types know | a PDB that brings types | ``test_inheritance`` | 4.1-4.4 |
    | 6 | the result list (columns, rows, double-click jump, right-click menu) | the run opens ``[PyClassInformer] N vftables`` | ``test_ui.TestChooser`` and the list tests | 6.1, 6.5, 9.31 |
    | 7 | the Output dump, the summary, the verbose dump | ``rtti``, ``summary``, ``verbose`` | ``test_report`` (125) | 8.1-8.6, 8.10-8.11 |
    | 8 | comments on the vftables, the ctors/dtors and the structures | ``annotate`` | ``test_annotation`` (106) | 2.3, 8.13, 9.9-9.10, 9.35 |
    | 9 | renaming the virtual methods and the possible ctors/dtors | ``rnvm``, ``rncd`` | ``test_ui.TestMethodClassifier`` | 6.8, 9.4, 9.26-9.28 |
    | 10 | the class folders of *Functions*/*Names*, and the tree window | ``exana``, ``mvvm``, ``mvcd`` | ``test_ui`` (the folder and tree classes) | 6.2-6.3, 6.6-6.7 |
    | 11 | library classes: the ``FUNC_LIB`` flag and the colours | automatic | ``test_utils``, ``test_colors``, ``lib_classes.json``'s own rules test | 5.7-5.8, 9.14, 9.34, 9.37 |
    | 12 | the exports: JSON, CSV, text | three menu entries and three in the list's right-click menu | ``test_report`` | 7.1-7.4 |
    | 13 | porting the names: save, preview, import | three menu entries and the same three in the right-click menu | ``test_port`` (331) | 9.1-9.51, 9.52-9.74 open |
    | 14 | the seven menu entries, the hotkey and the toolbar | the menu bar menu, ``Alt+Shift+L``, the toolbar | ``test_ui``, ``test_qtutils`` | 9.70-9.78 |
    | 15 | every sentence the plugin says | the Output window | ``test_the_sentences`` (26), ``test_sentences_tool`` (33), items 65 and 69 | 8.1-8.13 |
    | 16 | the IDA 9.5 layer itself: the 9.5 calls, the older ones, ARM/ARM64 | all of the above | ``test_ida_9_5_api``, ``test_ida_compat``, ``test_apidocs``, ``test_sdk_check`` | every row of §1-§9 |

    What the table made clear, and what did not need a change:

    * **no feature is entered from nowhere.**  The options dialog is not a
      console call that the README forgot to mention: the plugin's own menu entry
      asks the questions first (``run_pci()``, ``pyclassinformer_plugin.py:996``),
      and ``Canceled`` is printed when the dialog comes back empty;
    * **no option is plumbed but unread.**  All fourteen of ``pci_config`` are read
      where they matter (``getattr(config, "summary", True)`` and friends in
      ``pyclassinformer.py``; ``config.mvvm`` and friends in
      ``method_classifier.py``), each is a control of the form, each has a row in
      the README's options table, and -- the two checks this round added -- each
      one *reaches the config through* ``show()`` and each one is set to a
      non-default value by some test, so both of its paths run;
    * **the exports and the port entries are the same seven entries**, three in
      the menu bar's menu and the import/preview/save three in the list's
      right-click menu: the labels differ, the action names do not
      (``pyclassinformer:port_save`` / ``:port_check`` / ``:port_apply``,
      ``pyclassinformer:export_json`` / ``:export_csv`` / ``:export_text`` --
      ``pci_port.PORT_ACTIONS`` and ``pci_chooser.EXPORT_ACTIONS``).

    What is *not* proven, and is not going to be pretended otherwise: the real
    IDA column is a list of sections, and a section is a list of rows a person
    has to paste an answer for.  Of the 135 rows, the ones rounds 114-118
    answered are 9.70-9.78; 9.79 is round 121's own question, 9.80 is round
    133's, 9.81 is round 135's, 9.82 is round 136's, 9.83 is round 137's, 9.87
    is round 145's and 9.88 is round 146's;
    rows 9.52-9.74 need a second build of the same binary, and most of 1.x-8.x
    need a binary this repository does not ship.  Each row says what it needs
    and what to write down.

67. **The signature of a slot, and the slot that holds another name (round
    121).**  A vftable slot is a *position*.  The port file has always carried
    the class, the slot index and the mangled name of the method, and the file
    is imported into a *different build* of the same program -- where the same
    position can hold another overload (a virtual added or removed, an inline
    definition that changed, another compiler setting).  Nothing in the file
    said so, so the import wrote the name of one function onto another one and
    counted it as a success.  This round carries the part of the name that
    makes it *that* method and compares it at the other end:

    * ``pci_port.slot_signature(name)`` returns what follows the ``@@`` of a
      plain decorated member name -- ``?speak@Dog@@UEAAXXZ`` gives
      ``@UEAAXXZ``, and a nested class ``?speak@Dog@Outer@@UEAAXXZ`` gives the
      same, because the ``@@`` is what ends the class path.  It answers ``""``
      for everything it cannot take apart with certainty: an operator
      (``??4Dog@@QEAAAEAV0@AEBV0@@Z``), a template (``?$…``, which may contain
      ``@@`` inside its own arguments), a demangled name (``Dog::speak``), an
      IDA-generated one (``sub_140001000``), and a name whose tail is only the
      terminator (``?speak@Dog@@Z``).  ``""`` always means *cannot tell* and is
      never compared with anything;
    * ``vftable_record()`` writes it next to the name (``"signature": ""`` and
      ``"signature": "@UEAAXXZ"`` both appear in the README's example), so a
      file written by this round and a file written before it both still load:
      an older file has no ``signature`` key, and ``plan()`` reads it with
      ``slot.get("signature") or ""``, which compares as *cannot tell* (a test
      imports a file with the key deleted, and every name is written as before);
    * ``plan()`` asks the receiving database for the name of the same slot and
      puts ``signature_here``, ``signature_there`` and the boolean
      ``other_signature`` into the action; the answer gained the count, and
      ``format_plan()`` says ``N slots hold another method here than in the port
      file, so their names stay`` **before** the write;
    * the apply counts those slots under ``other_signature`` and prints
      ``refusal_sentence("other_signature", …)``, which names *both* signatures
      and the address -- once, for the first slot of that kind (``_failed()``
      says the first of its kind and counts the rest, so a class with thirty
      moved slots is one line and one number).  It does **not** refuse the file and it does **not** veto
      the write: ``force`` still writes every slot
      (``test_a_forced_write_still_writes``).  The first draft refused them,
      and that broke a contract of the port: a name that is already in the
      receiving database is never replaced (it is the database's own name, from
      its own build), and a *refusal* would have said instead that the file was
      wrong.  Both facts are kept -- the name stays, and the count says why the
      name it would have written belongs to another function.

    What is *not* proven, and is why the line is a reason to look rather than a
    verdict:

    * that a differing signature means a different function.  It usually does,
      but a compiler can also change the signature of the *same* function
      between two builds (``__cdecl`` against ``__fastcall``, a reference
      against a pointer, a ``const`` this), and then the slot holds the method
      the file means and the plugin still says its name stays.  The analyst
      reads the two signatures and decides, and ``force`` is the way to act;
    * that the split at ``@@`` is in the SDK.  It is not: the decorated-name
      grammar is Microsoft's (``name.hpp`` says nothing about it -- the plugin
      only ever asks ``ida_name.demangle_name()`` and ``is_ident()``), so the
      five shapes above are pinned by tests against the names a PDB hands in,
      not against a header;
    * that a *receiver* whose slot has no name at all is not reported: an empty
      name here gives ``""`` and is not ``other_signature``, which is the
      intended reading (nothing is being replaced) but is one of the two
      branches a real PDB run would settle -- row 9.79 of
      ``docs/real-ida-checks.md``.

    Six tests in ``tests/test_port.py`` cover it (the signature in the file, a
    plain database whose names carry none, the six shapes ``slot_signature()``
    takes apart and leaves alone, the plan's sentence, the forced write, the
    file from before this round), and
    ``test_a_pdb_name_of_this_database_is_not_replaced`` now asserts the new
    counter and the sentence instead of only ``kept`` -- the name still stays,
    which was and is the contract; only the reason it stayed is said.

68. **The audit of round 121, and the five things it found (round 122).**
    Round 121 changed the *file* -- a new key, a comparison, a counter -- and a
    change to a file format is the kind that is wrong in a corner nobody looks
    at.  This round re-checked every claim item 67 and the README make, by
    running them rather than reading them, and by asking the same question of
    every path that produces a document of the same kind:

    * **the documented example is the written file** --
      ``tests/test_port.py::TestThePortFile::test_the_documented_example_is_what_is_written``
      compares the README's JSON with ``collect()``: the top level, a vftable
      row and a *method's* keys (as sorted key sets, so a key in one and not the
      other fails, while the order inside a row is not compared).  That is the
      check the new key had to pass, and it did -- the r121 edit was made
      because this test failed without it;
    * **an older file still imports**: a saved file with the key deleted is
      applied and every name is written (``test_a_file_from_before_this_round_still_imports``);
    * **the other direction too** (new this round): a file carrying a key this
      version does not know is *accepted*, because a format that refuses
      unknown keys turns every addition into a new ``format_version``
      (``test_a_key_from_a_later_version_is_ignored``).  So a 9.5 user with the
      r120 plugin can import a file written by r121: that version validates the
      keys it knows and never looks for ``signature``;
    * **the preview's number is the apply's number** (new):
      ``test_the_plan_counts_what_the_apply_counts`` builds two moved slots and
      asserts that the plan says 2, the apply counts 2, and the sentence is said
      once;
    * **the sentence is named by a test** -- the one line round 121 added is
      quoted in full in ``test_a_pdb_name_of_this_database_is_not_replaced`` and
      in the new refusal class of ``tests/test_the_sentences.py``;
    * **and two counts of this document are checks now**, because the audit
      found them stale by hand: item 66 said 233 for ``test_port`` when the
      module had 238, and it had 240 by the end of this round.
      ``test_the_feature_table_counts_its_tests`` loads every ``module (N)`` of
      the table and compares it with the count, and
      ``test_every_test_the_documentation_names_exists`` refuses a name no test
      defines -- the two ways a document about tests rots quietly.

    The five things the audit found, all fixed here:

    1. **``document_from_report()`` dropped the signature.**  A port file has
       two sources: ``collect()`` (a database) and the conversion of a JSON
       report (``document_from_report()``).  Only the first wrote the new key,
       so importing a *report* could not tell a moved overload from the method
       the slot holds, while importing a *port file* of the same names could --
       two ways of making the same document with different answers.  The
       signature is read off the name and not off this database's comments, so
       the conversion writes it too now
       (``test_a_converted_file_carries_the_signature``,
       ``test_a_converted_file_says_a_slot_holds_another_method``);
    2. **``"signature"`` was not in ``SLOT_TEXT``**, the tuple
       ``document_problem()`` validates.  A file with ``"signature": 5`` passed
       the gate, and then ``plan()`` compared the number 5 with a mangled tail
       and said *"another method"* about a damaged file.  Every other field of a
       slot is refused by name when it is not text; this one is now too
       (``test_a_signature_that_is_not_text_is_refused``);
    3. **a static data member's tail was taken for a signature.**
       ``?value@Dog@@2HA`` gave ``@2HA``: the ``2`` says *public static data*,
       not a calling convention, and nothing in a vftable is a data member.  A
       slot named with such a symbol would have been reported as holding
       another method, which is a false sentence.  ``slot_signature()`` now
       requires the character after the ``@@`` to be a letter -- a decorated
       function starts with its access and convention (``UEAA``, ``QEAA``,
       ``SAXXZ``, ``W3AE``), a data member with a digit -- and three names pin
       it;
    4. **``plan()`` compared a signature that is not text.**  The gate
       (``document_problem()``) refuses such a file, but ``plan()`` is also
       reachable without it, and there the number went into the comparison and
       made every such slot "another method".  A value that is not text is
       *cannot tell* now, and a test calls ``plan()`` directly with a damaged
       file to pin it (``test_plan_is_not_fooled_by_a_damaged_file``);
    5. **``refusal_sentence()``'s docstring said "two reasons"** while the
       function had three branches since round 121.  The docstring is where the
       next reader learns what the three sentences are for, so it says three
       now, and the third one's own nature -- not a refusal of the *file*, but
       of one slot's name -- is written down there.

    And one thing the audit could not check until it was written down: the
    round-119 walk (item 65) reads the text of ``print()``/``msg()`` calls, so
    the sentences ``refusal_sentence()`` builds were outside it.  They are
    quoted in a test of their own now, and item 65's arithmetic says so: **115**
    sentences, **92** named, 23 explained.

    What this round does *not* claim:

    * a differing signature is still a **reason to look**, not a verdict.  The
      compared tail begins with the access specifier and the calling
      convention, so a build that made a method private, or compiled it with
      another convention, keeps the same function at the same slot with another
      tail and is reported as "another method"
      (``test_an_access_change_is_a_different_signature``).  ``force`` is the
      way to act on that reading;
    * nothing here is a real-IDA measurement.  Rows 9.52-9.74 and the new 9.79
      still need two builds of the same binary; the mock proves the *logic* of
      the comparison, not that a real PDB's names are shaped the way the tests
      assume.

69. **The sentences, as a script, and what a hand count could not do (round
    123).**  Item 65 walked every sentence by hand and wrote three numbers down:
    112 sentences, 89 named by a test, 23 explained in prose.  A hand count
    cannot be re-run, and when this round wrote its rule down it turned out not
    to name one number at all -- "a prefix of one of its value-free runs, letters
    only and at least twelve of them" reads as *the whole run* (75 of the 112 on
    this tree) or as *any twelve letters of it* (95), and 89 was neither.  So the
    walk is a script now, ``tools/sentences.py``, and its rule is the whole of
    what it does:

    * a **sentence** is the constant text of a ``print()``/``msg()`` call in
      ``pyclassinformer_plugin.py`` or under ``pyclassinformer/`` -- directly,
      through ``%``, through ``.format()`` or as an f-string.  A text assembled
      elsewhere (``print(PREFIX + text)``) is not one: the words are the other
      function's, and that is why ``refusal_sentence()``'s three sentences are
      quoted by a test of their own (``tests/test_the_sentences.py``);
    * the plugin's prefix (``[PyClassInformer]``, ``PyClassInformer:``) and its
      own name are **not words** of a sentence: a test asserts the words after
      the prefix, and the name is in hundreds of assertions that have nothing to
      do with the sentence being read;
    * the rest is split at the values it fills in, each run is reduced to its
      letters, and the tests are read **as the parser sees them** -- every string
      constant of ``tests/``, with implicit concatenation already joined, so a
      wrapped sentence is still one string and two unrelated strings are still
      two.  A digit in a test is a *boundary*, not glue: ``"at 3 was"`` must not
      read as the word ``atwas``;
    * then, per sentence: **whole** when a run of at least twelve letters is
      inside one test string; **partly** when only a window of twelve letters is,
      and the window is printed; **not at all** when neither.

    On this tree, verbatim::

        sentences: 151 in 15 files: 107 quoted whole, 27 partly, 17 with no twelve letters in a test (10 of them skeletons)

    The 27 *partly* sentences are printed one per line with the window that is
    in a test (``'ParsingtheRT'``, ``'thiscannotbe'``, ...), so a reader can see
    what was matched and judge it.  The 17 that no twelve letters of are in a
    test are the ones this round had to explain, and they split cleanly:

    * **ten are skeletons** -- ``"  %s: %s"``, ``"  %-14s %-62s %s"``,
      ``"############### %s (%s) ###############%s"``, ``"%s%s"``,
      ``"[PyClassInformer] %s"``, ``"[PyClassInformer] %s%s"``,
      ``"[PyClassInformer] Warning: {}"``, the two indented lines
      (``"          {}: {}"``, ``"          at {}"``): nothing but values and
      punctuation, so there is nothing to quote;
    * **seven are short**: ``"[PyClassInformer] Starting"``, two
      ``"[PyClassInformer] Done"``, two ``"[PyClassInformer] Canceled"``,
      ``"[PyClassInformer]%s, loaded from %s"`` (the only words are "loaded
      from", eleven letters) and ``"[PyClassInformer] Names of {} saved to {}
      (from {})."`` (the words are "Names of" and "saved to", seven and eight
      letters).  Every one of these *is* asserted by a test -- ``test_ui.py``
      quotes the banner and the three one-word lines, ``test_port.py`` quotes
      "Names of 2 vftables saved to" -- the window the walk needs is simply
      coarser than the words a human writes.

    So the audit's own invariant is unchanged and now enforced: **every sentence
    is either quoted by a test or has a written reason**, and
    ``python3 tools/sentences.py --check`` fails when a sentence becomes
    unquoted without one, or when a reason outlives the sentence it was written
    for (a reworded line must be re-read).  ``tests/test_sentences_tool.py`` runs
    both refusals against a stand-in repository -- a new unquoted sentence is
    caught, a dead reason is caught -- pins the readers (``%``, ``.format()``,
    f-strings, a text assembled elsewhere, the prefix and the name, the digit
    boundary, a wrapped test), and asserts that this document quotes the
    script's header line **verbatim**, so the numbers above cannot drift from
    the code.

    **Round 254 read the second copy.**  The same six numbers were on the front
    page in README's own words -- "the **112** ``print()``/``msg()`` sentences
    ... 78 before, **89 now** ... twelve of them are format skeletons ... two
    need a crafted binary" -- written by round 119 and compared with nothing:
    the line above is held by a test, README's sentence was held by no one, and
    it was 39 sentences out of date.  README now ends that paragraph with one
    sentence of a fixed shape, and ``readme_stated()`` reads it back:
    ``check_readme()`` compares its six numbers with the walk's on every
    ``--check``, names both when they differ, and refuses a reworded sentence
    rather than passing in silence (``TestTheNumbersOnTheFrontPage``).  A
    stand-in repository with no README is not a fault -- there is nothing to
    compare -- so the fixtures of ``tests/test_sentences_tool.py`` keep working.

    What the script does **not** claim:

    * *partly* is a pointer, not proof.  Twelve letters is a weak test on
      purpose (a longer window would call "Names of 2 vftables saved to"
      unquoted); it proves a test contains those twelve letters, and the window
      is printed so the reader can see whether that is the sentence or a
      coincidence.  ``'isnotreporte'`` of the 8192-byte warning is the one worth
      a second look;
    * it reads *string constants*: a test that assembles the expected sentence at
      run time out of pieces is invisible to it, and so is a sentence that never
      reaches a ``print()`` -- such as the three ``refusal_sentence()`` builds;
    * the two hand numbers of round 119 are superseded, not corrected: 89/23
      cannot be reproduced, and that is the defect this round removes.  The
      numbers that count from here are the script's.

70. **The answers of the dialog, kept between runs (round 124).**  Not one
    call of this document was needed for it -- ``json``, ``open`` and ``print``
    are the standard library -- which is why the round is written down here as a
    *format*, the one new surface a user can see and hand-edit:

    * the file is ``pci_options.json``, beside ``pyclassinformer/pci_config.py``
      (``pci_config.PATH``).  No registry, no database, no Qt setting: a plugin
      folder copied to another machine takes the answers with it, and one folder
      is one set of answers;
    * it holds a marker and a version, the same shape as a port file:
      ``{"format": "pyclassinformer-options", "format_version": 1,
      "options": {...}}`` -- one boolean per option of ``pci_config.OPTIONS``.
      The shape is what lets a reader tell one of this plugin's files from
      another, and what lets a later version add a key;
    * read on **every** dialog (``pci_config.saved()``, from
      ``pci_form_t.show()``), written **only** when the user pressed OK *and*
      the new ``remember`` box was ticked (``pci_config.save()``, from the menu
      entry, before the run).  Cancel writes nothing; unticking the box keeps
      the run and leaves the file alone;
    * the reading is forgiving on purpose, one key at a time: a name this
      version does not know and a value that is not a boolean are both ignored,
      so a file written by a later version never breaks an older one, and a
      hand-edited ``"verbose": "yes"`` is the default rather than an error;
    * a file that cannot be *used* -- broken JSON, another ``format``, no
      ``options`` object, a file that cannot be read -- is **one** warning
      naming the path and the reason, and the dialog starts from the defaults.
      A missing file is silent: the first run of this version has nothing to
      read, and a warning there would be a warning about nothing.  A folder that
      cannot be written is the other warning, and the run goes on: the answers
      are a convenience, never a reason for a run not to happen.

    What it does **not** claim:

    * it is not per database.  Two databases opened with one plugin folder share
      one set of answers.  Naming the .idb in the file would make a copied
      binary forget its answers, which is worse than sharing them;
    * the write is not atomic -- no temporary file and rename.  A crash in the
      middle of ``json.dump()`` leaves a truncated file, and the truncated file
      is refused by the reader with the warning above.  The defaults are the
      fallback, so the worst case is exactly the behaviour before this round;
    * the ``remember`` option is itself an option: it is in the file like the
      other twelve, so a user who unticks it once does not have to untick it
      again -- and a user who wants the old behaviour sets it false and the file
      stops changing;
    * nothing here is a real-IDA measurement.  What a real IDA does with a
      read-only plugin directory is what Python does with it (``OSError`` from
      ``open``), and the model is Python -- but a plugin folder under a
      protected ``Program Files``, and an IDA that runs it as a different user,
      are the two cases nobody has run;
    * the file is not checked for a byte-order mark, unlike the class rules
      file (round 96): it is written by ``json.dump()`` here, and a hand-edited
      file with a mark is refused with the warning.  A mark-tolerant reader is
      a change to make if a real user ever reports it.

71. **The folder of the last export (round 125).**  The export dialog takes a
    *file name* -- ``ask_file()`` is asked with ``<input>_pci.json`` and no
    folder -- so every export opened wherever IDA had last been and a second
    export had to be navigated to the same folder again.  The folder is now
    remembered, in a file of its own:

    * ``pci_export.json``, beside ``pyclassinformer/pci_config.py``
      (``pci_config.EXPORT_PATH``), holding ``{"format":
      "pyclassinformer-export", "format_version": 1, "last_dir": "..."}`` --
      the same marker-and-version shape as the options file;
    * a file of its own on purpose.  It is written after **every** export that
      succeeded, while the options file is written only when the user ticked
      *Remember these answers*; one file with two lifetimes is one file that
      loses one of them;
    * read by ``pci_report.export()`` when it builds the default name, and the
      folder is joined to the name, so the dialog opens there.  The name itself
      is unchanged (``<input>_pci.<fmt>``, ``_default_name()``);
    * written by ``pci_config.remember_export(`` ``path)`` after the file is on
      disk -- a record that cannot be written says so once and does **not** make
      the export look failed, because it is not;
    * a missing record is silent (no export behind it), a record that cannot be
      read -- broken JSON, another ``format``, a ``last_dir`` that is not a
      string -- says so once and the dialog behaves as before, and a folder that
      no longer exists is silent: the record is right and the disk changed.
      "Once" is per session *and per file*: a run that exports six reports into
      a read-only plugin folder prints the same line once, and a second file
      that is broken gets its own line, because it is another thing that is
      wrong (``_said_once()``);

    What it does **not** claim:

    * it remembers *one* folder, not one per format: a CSV export and a JSON
      export go to the same place, which is what a run that exports both wants;
    * it records the folder only after a write that succeeded.  A cancelled
      dialog moves nothing, which is right -- nothing was exported;
    * it is not per database, like the options: one plugin folder, one folder;
    * the folder is remembered for a *script* as well (``export(result, path)``
      records it too), so the next dialog also starts where a script wrote;
    * the folder in ``defval`` is documented behaviour, not a guess:
      "This function displays a window with file names present in the directory
      pointed to by 'defval'" and "``defval`` default value. will be displayed
      initially in the input line. may be nullptr may be or a wildcard file
      name" (kernwin.hpp:8636-8637, :8649-8650; the function is
      kernwin.hpp:8654).  What a real IDA shows *in the input line* -- the full
      path or only the name -- is the model's blind spot: it records the
      argument and answers, and the tests assert the argument;
    * nothing here is a real-IDA measurement: a real dialog on a network share,
      and a full path in a dialog that a user then edits, are the two cases the
      model cannot show.

72. **"Report only", and the five options that write (round 126).**  Five of
    the options change the database: ``annotate`` writes comments, ``rnvm`` and
    ``rncd`` write names, ``mvvm`` and ``mvcd`` move functions into class
    folders.  Running without any of that meant unticking five boxes and
    remembering to untick them again next time.

    * one option, ``report_only``, is exactly those five turned off.  The five
      are one tuple, ``pci_config.WRITES``, and not a list copied into three
      places: the constructor, the dialog and the README all read it, and a test
      fails if the tuple stops being the five documented options;
    * the constructor *enforces* it -- ``pci_config(report_only=True,
      annotate=True)`` has ``annotate`` off -- because "report only" is the
      whole meaning of the option, not a suggestion a later argument can
      override.  A dialog that showed one plan and built another would be the
      dead control this repository has a test against;
    * the dialog shows the plan: ticking the box unticks the five *and* greys
      them out (``EnableField(ctrl, False)``), and unticking it gives them back
      as they were when the dialog opened.  The model used to throw
      ``EnableField()`` away, so "the options are greyed out" was a claim no
      test could see (round 126 made the mock record it in ``Form.DISABLED``);
    * the run says so once, in the Output window: ``[PyClassInformer] Report
      only: no name, comment or folder was written to the database.``  Without
      it a user cannot tell a read-only run from a run whose steps all failed
      quietly, and a run *without* the option says nothing about it.  A run that
      found nothing returns before the line, because it carried out no plan and
      ``Nothing found`` already says why;
    * the option is the *last* parameter of the constructor, so a positional
      call written before this round -- ``pci_config(True, False)`` -- still
      means "all data, no RTTI dump".  The form and the README put it second,
      where a reader looks for it, and nothing compares that order with the
      signature on purpose: one is presentation, the other is compatibility;
    * the option is remembered with the others (round 124), so a read-only run
      stays read-only.  The saved file holds the resolved plan, which is what
      makes the next dialog show it without a second rule;
    * two owners of one control do not fight: on an IDA without ``ida_dirtree``
      the note of round 120 owns ``exana``, ``mvvm`` and ``mvcd`` and keeps them
      off, so unticking "report only" gives the other two back and leaves those
      three where the note put them.  The first version of this code gave them
      back as enabled fields on a dialog that cannot use them, and the test that
      asks for a form without a dirtree is what noticed.

    What it does **not** claim:

    * it does not make the run read-only *of the database file*: a parse still
      defines structures and applies types (``create_struct()``,
      ``apply_tinfo()``, ``del_items()``), because that is what the plugin reads
      RTTI through.  The five options are about names, comments and folders;
      "report only" is those five and nothing else.  A run that must not touch
      the ``.idb`` at all needs a copy of it, and the README says so;
    * "the five" is a list, and the list can be wrong: a *sixth* writing option
      added later is off no test until someone puts it in ``WRITES``.  The test
      that names the five is the reminder, not a proof;
    * nothing here is a real-IDA measurement: that a real IDA greys a
      ``ChkGroupControl`` member out, and that a disabled member cannot be
      clicked, is the header's ``EnableField(TWidget *, bool)`` and the model's
      reading of it -- a real dialog is the measurement that is still missing.

73. **Hiding the library classes from the list (round 127).**  On a Microsoft
    binary most vftables are library code -- ``std::``, MFC, the C++ runtime --
    and the class a person is looking for is somewhere between them.  The list
    already told the two apart by *colour*: ``OnGetLineAttr()`` paints a row
    whose ``LIBLIB`` bit is set, the same flag the Classifier tree reads.  A
    colour cannot be sorted, searched or counted, and the right-click menu of
    the list had room for one more entry.

    * the entry is ``pyclassinformer:hide_library``,
      ``PyClassInformer: Hide the library classes``, and it is in the **context
      menu of the list only** -- there is nothing to hide when no list is open,
      and a menu entry that does nothing is worse than no entry.  It is
      registered and unregistered with the three export entries, so a load that
      refuses those refuses this one too and says so:
      ``[PyClassInformer] Warning: the "PyClassInformer: Hide the library
      classes" entry could not be registered (...). It is not in the context
      menu of the list.``  The handler reaches the module's ``CURRENT``, so the
      entry of an *older* copy of the plugin toggles the list that is open now,
      the way the menu entries of round 104 do;
    * the filter is the *window's*, not the data's: the chooser keeps
      ``self.rows`` (every row the parse found) and ``self.items`` (what it
      shows), and hiding only re-derives ``items``.  ``data``, the report file,
      the JSON/CSV/text export and the Method Classifier tree keep every row --
      a test builds the JSON before and after the toggle and compares it;
    * every index the window asks for is an index into ``items``
      (``OnGetSize()``, ``OnGetEA()``, ``OnGetLine()``, ``OnGetLineAttr()``,
      ``OnSelectLine()``), so hiding rows must not shift the mapping; the test
      walks every index of both views and compares the addresses;
    * the window is re-drawn with ``Refresh()``, which the SDK documents as
      "Causes the refresh callback to trigger" (``py_kernwin_choose.py:232``);
      the chooser has no ``OnRefresh()``, so what a test can see is that
      ``items`` changed and that ``Refresh()`` was called (the model records the
      call in ``Choose.REFRESHED``);
    * the choice belongs to the session: ``pci_chooser.HIDE_LIBRARY["on"]``, and
      the next list opens with what the last one showed.  Closing IDA forgets
      it.  It is deliberately *not* a ``pci_*.json`` record like the options
      (round 124) and the export folder (round 125): those are answers about the
      database, this is a view of a window;
    * both directions say what happened, in the Output window:
      ``[PyClassInformer] Hiding 12 library classes of 60 rows: the report, the
      export and the tree keep every row.`` and ``[PyClassInformer] Showing all
      60 rows again, the library classes included.``  A script that calls the
      handler with no list open gets ``[PyClassInformer] Note: the list is not
      open, so there is nothing to filter.`` and nothing else happens;
    * the same path from a script: ``pci_chooser.filter_action_t().activate(None)``
      toggles the list that is open (that is exactly what the entry does), and
      ``pci_chooser.HIDE_LIBRARY["on"]`` is the remembered choice.  There is no
      ``pci_config`` option for it on purpose: an option is remembered in a file
      and applied by the run, and this belongs to neither (the round-124 test
      that demands a README row and a form control for every option is part of
      why it is a view entry, not a fourteenth option).

    What it does **not** claim:

    * nothing here is a real-IDA measurement: that a real 9.5 draws the entry in
      the context menu of a chooser, that ``Refresh()`` re-draws the rows a
      filtering ``OnGetSize()`` describes, and that the call does not fight
      IDA's own refresh of the same widget, are the SDK's ``Refresh()`` and the
      model's record.  Row 9.80 is the measurement;
    * the tree keeps every row, by design: a user who hides the library classes
      in the list still finds them under ``Method Classifier``.  Hiding them
      there would mean moving functions, which is an option (``mvvm``/``mvcd``)
      and a write;
    * "library" is ``LIBLIB`` on the vftable's type descriptor -- the same flag
      the colour uses.  A class the parser cannot place (no type descriptor) is
      not library and stays in the list; a *renamed* library class is still
      library, because the flag comes from the binary and not from the name;
    * the count in the sentence is the rows *this* list hid; a parse that found
      no library class says ``Hiding 0 library classes of 40 rows`` rather than
      pretending the filter did something.

74. **Only the entry IDA is not drawing is written again (round 128).**  Round
    115 wrote the whole menu again on every load -- detach, attach, all seven --
    because no call answers whether an action is *in* a menu.  Round 116/117
    then read the menus themselves, but only for the *report*: the repair still
    wrote blind, and one state had no name at all -- an action IDA still has
    whose menu item is gone, which looks present to both questions
    ``entry_is_there()`` can ask (the session's record and
    ``get_action_label()``).

    * the third question is asked of the menus: ``qtutils.menus_holding()``
      returns the items of every menu that holds a ``PyClassInformer:`` label
      (the Qt walk of round 116), and ``entries_not_drawn()`` answers which
      labels are in none of them.  Labels are compared *text for text*, the same
      rule ``report_menu_entries()`` prints, so a menu holding
      ``PyClassInformer: Exports RTTI report as JSON...`` draws nothing of this
      plugin;
    * three states, and none of them is read as "nothing is missing": ``read``
      (a menu of this IDA holds a label, and its items are known), ``no menu``
      (no menu of this IDA holds any label of this plugin -- the menu itself is
      gone, and ``create_menu()`` is the repair, so every entry is reported) and
      ``no qt`` (idalib, text mode: nothing is known, and the round-115 pass
      over all seven is kept);
    * the load now writes back only what is not drawn -- and a load that finds
      all seven drawn has nothing to write.  (Registration is a different path:
      an entry whose name is already taken is taken back and registered again,
      rounds 104/105, because the handler of an update must replace the old
      copy's.  That take-back detaches the menu item too, and this round does
      not change it -- the pass this round narrows is ``attach_the_entries_again``
      alone.)  The sentences are:
      ``[PyClassInformer] all 7 labels are in the menu IDA draws: no entry was
      taken out or put back.`` when the menus were read and everything is there,
      and ``1 of the 7 labels were not in the menu IDA draws
      (pyclassinformer:export_json); each was detached from the menu and
      attached again: IDA answered True for every one.`` when one is missing.
      The entry that is in the menu where it belongs is not moved, which is what
      round 115 could not promise in a menu the user is looking at;
    * ``repair_menu()`` reads the same menus: it names the entries IDA is not
      drawing, writes only those again, and says ``nothing to repair`` only when
      both questions are empty -- so the console and the load cannot disagree;
    * the state that had no repair is repaired: a registered name whose item is
      gone is in ``entries_not_drawn()``, so the attach pass writes it again.
      ``missing_entries()`` is unchanged on purpose -- it answers the two
      questions of the action API, and this is a third one from a different
      source (Qt), which the sentences keep apart;
    * the pass is asked *after* ``put_the_entries_back()``, because a repair can
      register an entry whose item is still not drawn (the case of row 9.75), and
      the question of this pass is what IDA is not drawing *now*.

    What it does **not** claim:

    * nothing here is a real-IDA measurement: that a real 9.5's menus can be
      walked the way ``qtutils`` walks them, that a label is the text IDA draws
      (a translated menu or a themed one may not be), and that a detach-then-
      attach really puts an item back, are the SDK's ``QMenu.actions()`` and the
      model.  Rows 9.75-9.78 are where the measurement goes;
    * the Qt walk is best effort: a menu it cannot read (a wrapper that raises)
      is skipped, and a skipped menu is "not known", not "empty" -- but a menu
      that is *not open yet* (a submenu Qt has not built) is invisible to it, so
      a label IDA would draw when the menu is opened can be reported as not
      drawn.  The pass it causes is harmless (a detach and an attach of an entry
      that is there), and it is said rather than done silently;
    * a session without Qt keeps the old behaviour on purpose: this round takes
      no measurement away from a text-mode session, and the round-115 line is
      unchanged there.

75. **A load that stops leaves a record a session can use (round 129).**  The
    owner record is what keeps a reload from taking its own entries away (round
    103): ``_OWNER`` is the plugmod that owns the entries, ``None`` when no load
    does, and ``False`` while a load is in progress.  Every reader treats
    ``False`` as hands off -- ``pci_plugmod_t.term()`` returns without taking
    anything down, and the watch forgets itself when it sees an owner that is not
    its own -- so a load that raised anywhere between claiming the entries and
    taking them left the record saying "a load is in progress" for the rest of
    the session, and an *unload* afterwards kept the entries in the menu for
    good.

    * the rest of ``init()`` is one call, ``finish_the_load()``, so a failure
      anywhere in it is repaired in one place.  Sixty lines inside a ``try`` say
      the same thing less clearly;
    * ``the_load_stopped()`` sets the record back to ``None`` (the state a
      session has after an unload), stops a watch this load had already started,
      and says one line:
      ``[PyClassInformer] the load did not finish (RuntimeError: ...): no load
      owns the entries now, so a teardown and repair_menu() still work.``;
    * the plugin object stays on ``ida_kernwin``: ``repair_menu()`` reaches this
      load through it, and the object can repair the menu without a plugmod
      (``put_the_entries_back()`` never reads ``plugin_mod``);
    * the entries the failed load registered stay where they are.  They have the
      names the next load registers, and taking them down in a failure path
      could take down the entries of a session that is still using them;
    * the exception is re-raised, so IDA's own report -- the traceback -- follows
      the line instead of being replaced by it.

    What it does **not** claim:

    * what a real IDA does with a plugin whose ``init()`` raised: whether the
      plugin stays in *Edit > Plugins*, whether ``term()`` is called afterwards,
      and whether the entries it registered are left in the menu.  Nothing in the
      SDK describes it; row 9.81 is the measurement, and the record is left in a
      state a session can use whichever of the three it is;
    * the repair is the *record's*, not the menu's: an entry that is missing when
      the load stops is still missing, and the next load or ``repair_menu()`` is
      what puts it back -- which is exactly what the line says;
    * nothing here is a real-IDA measurement either: the tests raise from
      ``put_the_entries_back()`` and from the watch's start, which is the model.

76. **A call the Python layer does not document is read against its prototype
    (round 130).**  `calls` compared 93 of the 317 call sites with a Python
    signature and *listed* the other 130 as "no documented signature" -- an
    honest line that asked no question of them.  The Python layer of 9.5 does not
    spell out `ida_kernwin.create_menu()` (`kernwin.hpp:5720`),
    `ida_bytes.set_cmt()` (`bytes.hpp:2285`) or
    `ida_segment.get_segment_info()` (`segment.hpp:1012`); the header declares all
    three, and a call with one argument too many is a mistake whichever of the two
    layers documents it.

    * the same 130 call sites are compared with the declarations of the module's
      header (`header_index()`, `compare_call_sites()`), and the summary line
      carries three numbers: a Python signature, a header declaration, neither;
    * a declaration is read only when its line carries a marker (`ida_export`,
      `idaman`, `idaapi`, `inline`) and the parenthesis balances within twelve
      lines, and only the *first* `name(` of that line is taken:
      `inline bool idaapi is_code_ea(...) { return is_code(...); }`
      (`bytes.hpp:764`) declares `is_code_ea()`, and does not declare a second,
      one-argument `is_code()`;
    * a name declared more than once is a list of shapes, and a call fits when
      *some* overload accepts it: `jumpto(ea_t ea, int opnum=-1, int
      uijmp_flags=UIJMP_ACTIVATE)` (`kernwin.hpp:5337`) and
      `jumpto(TWidget *, place_t *, int, int)` (`kernwin.hpp:6021`) are both
      `jumpto()`, so a one-argument call and a four-argument call are both right;
    * the one rule the comparison needs is the buffer the binding returns: a
      leading `qstring *` is a returned string in Python, and a leading
      `char *buf, size_t bufsize` pair is a returned string too --
      `get_func_name(qstring *out, ea_t ea)` (`funcs.hpp:516`) is
      `get_func_name(ea)`, and `get_file_type_name(char *buf, size_t bufsize)`
      (`loader.hpp:501`) takes no argument at all.  Without that rule the
      comparison refused 13 calls, and every one of them is such a name:
      `get_func_cmt()` (`funcs.hpp:392`), `get_func_name()`,
      `get_kernel_version()` (`kernwin.hpp:1424`), `get_input_file_path()`
      (`nalt.hpp:1411`), `get_file_type_name()`, `get_cmt()` (`bytes.hpp:2295`)
      and `get_segm_class()` (`segment.hpp:1611`);
    * the rule is the SDK's own, and not one this round invented for those 13:
      `python/idc.py` writes `get_func_name(ea)` (`idc.py:3250`) and
      `get_func_cmt(ea, repeatable)` (`idc.py:3266`) by hand, the buffer already
      gone;
    * the round also adds a reader of §4 itself.  Three rounds in a row inserted
      an item with a script anchored on a phrase of the *previous* item, and twice
      the phrase sat near the end of that item: the item was cut in two, its tail
      left after the new one, and every number the script prints stayed the same.
      `tests/test_sentences_tool.py` now reads the structure those numbers cannot
      see -- the items are numbered once and without a gap, and no two lines of
      one item are a copy of another -- and it fails on the duplicate this round
      found in item 75 and removed.

    What it does **not** claim:

    * that a prototype is the binding.  `calls` prints the cross-check, and it is
      blunt: the two layers give the same shape for **31 of the 75 names both
      describe**.  SWIG does much more than drop a buffer -- `msg(const char *,
      ...)` is `msg(text)`, `get_bytes()` keeps its buffer as an argument,
      `ask_str()` writes through one, an overload is chosen inside the wrapper --
      so what the 130 comparisons answer is "does this call pass more arguments
      than the prototype has, or fewer than it requires", not "is this call
      right";
    * the other direction is unchecked on purpose: an argument passed by keyword,
      and a call that passes the right number of arguments in the wrong order, are
      both invisible here (the header's parameters are C's, the binding's are
      Python's);
    * **0 have neither** is a fact about this SDK, not a property of the reader: a
      declaration that spans more than twelve lines, or one that no marker line
      names, falls back to "neither", and the line says so when it happens;
    * `idc.*` is not compared this way: those wrappers are hand-written Python in
      `python/idc.py`, which the apidoc reader already reads (§4.31);
    * nothing here is a real-IDA measurement.

77. **The library flag belongs to the class, not to the name a slot got (round
    131).**  A port file says of each vftable whether its class is library code,
    and `apply_plan()` marked that on the functions of the class's slots.  The
    call sat *inside* the loop that writes names, below the `continue` of a slot
    the file has no name for -- so a library class whose slot the file left
    unnamed stayed user code: the colour, the *Lib* column and the next port
    file's `library` field all said user code about a function the class says is
    library.

    * the flags are a pass of their own (`_library_flags()`), and it runs after
      the names, so a slot `add_funcs` has just made a function for is asked
      about as well;
    * every slot of the class is asked about: a slot the file has no name for, a
      pure one (the CRT stub belongs to no class; the *function* is still the
      class's) and one whose name the tool refused (a character, a length,
      another signature) are all functions of a library class;
    * an address that holds no function says nothing new here: the pass that
      carries a name has already said what happened to it, so `no_function` is
      counted once and `set_func_flags()` is never called at `BADADDR`;
    * a **dry run says the flags it would set**, which it did not: with nothing
      to write the flag was skipped, so "Would port the names of 2 vftables: 4
      renamed." was half of what the run would do.  It now reads "4 renamed, 2
      marked library";
    * the two paths agree again, and the classifier is the one they agree on:
      `rename_func()` writes the flag *before* it looks at the name (round 84), so
      a parse has always marked a library class's unnamed slots, and an import
      did not;
    * a function that is already library is not counted twice, and two slots that
      point into one function are one mark -- round 84's rule, unchanged, and
      `_library_flag()` is still the only place the flag is written.  (A *dry
      run* did count it twice: it cannot see the flag it did not set.  Round 133
      gave it the memory to count once, item 79.)

    What it does **not** claim:

    * that a real IDA paints the row from the flag: `set_func_flags()` answering
      success (funcs.hpp:915) is where the model stops, and what the *Lib* column
      and the colour do with `FUNC_LIB` (funcs.hpp:884) is a measurement this
      round does not take;
    * a class whose *entry* the plan could not match is not marked at all: there is
      no list of slots to walk, and the entry is reported as unmatched;
    * nothing here is a real-IDA measurement.

78. **A dry run makes no function (round 132).**  The docstring of `apply_plan()`
    says a dry run "counts what it *would* do and writes nothing", and the
    preview entry of the menu (round 92) is the caller that relies on it.  Four of
    the five writes kept the promise: a rename, a comment, a hierarchy comment
    and, since round 131, the library flag.  The fifth did not -- `add_func(ea)`
    was called before `dry_run` was looked at, so a preview of an import with the
    "make a function for a slot that has none" option on **created the function**:
    the database changed, and the line the user read said *Would port the names*.

    * the preview makes nothing.  The address is counted as the function a run
      would make ("Add a new function", "start address", funcs.hpp:1782-1789:
      `add_func(ea_t ea1, ea_t ea2=BADADDR)`, with the bounds that
      `find_func_bounds(..., FIND_FUNC_DEFINE)` finds), and the name the plan
      would write there is counted with it, so, when IDA makes the function, the
      preview's numbers are the apply's numbers
      (`test_a_dry_run_makes_no_function` runs both and compares their counters);
    * a run that *does* make a function says so: a counter word (`added`,
      "function added"/"functions added") is printed where a rename used to be
      printed alone -- ``4 renamed, 1 function added`` -- in the same order in the
      preview and in the apply;
    * a made function is counted when it can be read back, not when `add_func()`
      answered: a `True` and a `False` are both answers about a write, and the
      function that exists is the fact (the rule of rounds 99-102, and the reason
      `test_making_a_function_that_raises_is_a_sentence` exists).  A function the
      run made and then could not ask about says so on the address it made
      (`test_a_function_made_that_cannot_be_read_keeps_its_own_name`);
    * the flag of such a function is counted too: a library class whose slot has
      no function *and* the option on would get the function and the flag in one
      run, so a dry run says ``1 function added, 2 marked library``; without the
      option nothing would be marked there, and the same preview says
      ``1 not in a function`` instead.  Round 131's pass is told which addresses
      the run would make, and counts those alone;
    * a preview is a promise IDA can refuse, and *which* refusal is the
      header's business, not this round's guess.  `add_func()` says "success"
      (funcs.hpp:1782-1789) and nothing about when it answers ``False``.  The
      bounds it asks for come from `find_func_bounds()`, which answers
      "function exists already" (funcs.hpp:505-506) for an address that already
      belongs to a function, and `FIND_FUNC_IGNOREFN` is the flag that ignores
      those bounds (:492-494).  So the branch this tool takes -- *no* function at
      the address -- is the one case the header does not describe a refusal for.
      The mock answers ``False`` once so that what the tool does with that answer
      is pinned (`test_a_function_ida_refuses_to_make_is_not_counted`): the slot
      stays as it was and the line says `not in a function`, not `function added`.
      A preview cannot know either answer without writing, and writing is
      what it may not do; it is the same shape as a rename the preview
      counts and `set_name()` then refuses.

    What it does **not** claim:

    * that a **preview writes nothing at all**.  The file has to be matched
      against *this* database's RTTI, and a preview without a parsed result parses
      it -- and a parse defines the RTTI structures and applies the types to the
      RTTI bytes, which is exactly the exception item 72 lists for "report only".
      What this round makes true is the narrower promise of `apply_plan()`: the
      plan itself is carried out nowhere;
    * what a real 9.5 does with a function made at a slot -- its size, its flags,
      and what `add_func()` answers for an address that already belongs to a
      function.  The header says the *bounds* of that function are found
      (``FIND_FUNC_EXIST``, funcs.hpp:505-506) and stops there: nothing says
      whether `add_func()` answers ``True``, whether it changes the function, or
      whether it returns ``False`` because there is nothing to add.  Row 9.80 is
      where that is written down;
    * nothing here is a real-IDA measurement.

79. **A preview counts what the run would do, not one write per slot (round
    133).**  Round 132 made a preview count the function it *would* make, and
    that count asked no question about the name: it counted a rename for every
    address it would make a function at.  Round 133 asked the question, and the
    answer was three divergences, not one.

    * the question is the run's question (`_rename_verdict()`): the file's name
      is already at the address (``same``), the name there is IDA's own or the
      run is forced (``renamed``), or it is somebody else's and stays
      (``other_signature``/``kept``).  Two situations make that question
      necessary, and the header says something about both.  A name is set and
      deleted at an *address*, not on a function -- `set_name()`:
      "Set or delete name of an item at the specified address" (name.hpp:33) --
      while `del_func()` is "Delete a function" (funcs.hpp:426-430) and says
      nothing about the name: so a function deleted and made again is asked the
      name of the same address, and whether a real 9.5 leaves the name there is
      row 9.80's question, not this round's claim.  And a name can sit at an
      address that holds **no** function, which is the name the made function
      gets: `get_func_name()` is "Get function name" (funcs.hpp:512-516) -- of
      "any address in the function" -- so such a name is not a function name at
      all, and the fallback to the item's name (`get_short_name()`, name.hpp:463)
      is what reads it.  The preview said ``renamed`` for both
      (`test_a_dry_run_does_not_promise_a_rename_of_a_name_that_stays`,
      `test_a_dry_run_does_not_promise_to_replace_an_analysts_name`,
      `test_a_preview_says_a_signature_kept_the_name_of_a_made_function`);
    * one function, one ``added``: two slots of a vftable can hold one address
      (an inline method called twice, two names for one function, ICF in a
      release build), and the run makes that function once.  The preview made it
      twice ("2 functions added") because nothing was written between the two
      slots
      (`test_a_preview_counts_one_function_for_two_slots`);
    * one function, one flag: the same, one pass later.  A dry run cannot see the
      flag it did not set, so the run's answer -- `get_func_flags()` says
      ``FUNC_LIB`` the second time -- has to be remembered
      (`test_a_preview_counts_one_flag_for_one_function`);
    * the same divergence was there for a **rename** all along, since the preview
      entry (round 92): one function in two slots of one vftable, or in two
      classes, is renamed once and its second name is *kept* -- the run reads the
      name it has just written -- and the preview counted two renames
      (`test_a_preview_does_not_promise_a_rename_of_a_shared_function`).  It was
      not a round 132 regression, and it is fixed here;
    * the memory is the **run's**: ``would_write`` (the name each function would
      have, keyed by the function's start) and ``flagged`` (the starts whose flag
      it has counted) are made once in `apply_plan()`, not once per vftable, so a
      function two classes share is one function for both;
    * the question is asked of the database, and asking can raise:
      `_ida_owns_name()` answers with the guess the tool already had
      (`is_auto_name()`) when it does, which is also what an IDA too old to be
      asked gets (round 83).  That guess is one list since round 266 --
      `ida_compat.AUTO_NAME_PREFIXES`, seven prefixes, read by this file's
      `is_auto_name()` and by `method_classifier.rename_func()`'s fallback --
      because the two copies had drifted to three prefixes and seven.  The sweep of
      `test_no_call_of_the_sdk_ends_an_entry` found the unguarded question
      before this round was written.

    What it does **not** claim:

    * that the numbers agree when IDA refuses a write: `set_name()` and
      `set_func_flags()` can answer ``False`` or raise, and a preview counts what
      it would try (item 78's shape, unchanged);
    * what name IDA gives a function it makes at an unnamed address: the preview
      assumes one of its own, which a run replaces.  Until a real 9.5 says
      otherwise that is an assumption about ``sub_<ea>``, not a measurement;
    * nothing here is a real-IDA measurement.

80. **A folder that could not be made says so, once (round 135).**  The RTTI
    tree is built folder by folder: `/classes/`, `/classes/Foo/`,
    `/classes/Foo/vftable/`, `/classes/Foo/RTTI/`, ... for every class of the
    list.  `dirtree_utils.ensure_dir()` asked `dirtree.mkdir()` for each level
    and threw the answer away, and its docstring justified that: "it does not
    tell a folder that already exists from a failure".  The header says the
    opposite.  `mkdir()` answers a `dterr_t` (dirtree.hpp:494), and the enum it
    answers from has one value per situation, `DTE_OK` (:214) and
    `DTE_ALREADY_EXISTS` (:215) among ten (:212-225).  IDA's own Python example
    reads the answer before it moves a single function and treats exactly those
    two as success: `if result != ida_dirtree.DTE_OK and result !=
    ida_dirtree.DTE_ALREADY_EXISTS:` (plugins/idapython/api-examples/func/
    classify_ntdll_func.py:36), printing every other answer in hex on the line
    below (:37).  So "there" and "failed" are two answers, and the plugin was
    reading neither.

    The fix is small and is in the answer, not in the call:

    * `dterr_name()` turns an answer into its `DTE_*` name for a
      sentence, from the module the running IDA has and with the documented
      values as the fallback (`DTE_OK` 0, `DTE_ALREADY_EXISTS` 1), which is what
      the offline harness gets;
    * `ensure_dir()` treats `DTE_OK` and `DTE_ALREADY_EXISTS` as the folder
      being there -- the second is the answer for a folder the tree already
      holds, which `created` normally keeps from being asked for at all -- and
      every other answer as a tree the caller cannot fill: "the folder {}
      could not be made ({}), so the entries that belong in it are not in the
      tree."
      (`test_a_folder_that_cannot_be_made_says_so`,
      `test_a_folder_that_is_there_is_not_a_failure`,
      `test_the_answer_is_named`);
    * **once per answer**, not once per class: a full tree (`DTE_MAX_DIR`,
      dirtree.hpp:222) answers the same way for the next five hundred folders,
      and a line per folder would bury the first one.  The folder named is the
      first one that got the answer
      (`test_a_folder_that_cannot_be_made_says_so` counts one line for two
      folders);
    * a `mkdir()` that **raises** is the same sentence with the exception in
      place of the answer, because an exception is an answer the header does not
      describe (§5, round 98): `IDA raised OSError: disk full`
      (`test_a_mkdir_that_raises_is_a_sentence`).  Before this round a raise
      left the menu entry, because nothing around that call caught it;
    * the path is still returned and the walk still goes on: one folder that
      failed is one folder missing from the tree, not a stopped run.

    The mock had the same blind spot as the plugin, which is why the tests
    never saw it: `tests/mock_ida/ida_dirtree.py` answered `0` from every
    `mkdir()`.  It now answers the `dterr_t` of the header -- `DTE_OK` for a
    folder it made, `DTE_ALREADY_EXISTS` for one that was there, `DTE_BAD_PATH`
    for a path with no name in it -- so the two success answers are exercised by
    every test that builds a tree, and the failure answers have tests that pin
    the sentence.

    What it does **not** claim:

    * that the folders are the only answer nobody read: `add_item()` in
      `mc_tree.py` called `chdir()` -- `dterr_t chdir(const char *path)`
      (dirtree.hpp:336) -- and `link()` -- `dterr_t link(inode_t inode)` (:514)
      -- and the callers of `add_item()` threw away the `(inode, r)` it
      returns.  Round 138 closed that one (item 83);
    * that the sentence comes back in the next database of the same session:
      `_MKDIR_SAID` was a module-level set, so a second database that failed the
      same way said nothing.  Round 137 closed that for this flag and the other
      three of its kind -- it is now an `ida_compat.SaidOnce`, which forgets when
      the database changes (item 82);
    * which answer a real 9.5 gives for a folder that is there, and whether the
      `DTE_*` names reach Python at all: the header and IDA's own example are
      the evidence, row 9.81 is the measurement, and the plugin is right either
      way -- a module without the names falls back to 0 and 1;
    * that the failure answers are reached in a real run: the mock's tree and
      the plugin's are both built per chooser
      (`dirtree_t(my_dirspec_t(self))` in `mc_tree.py`) and the `created` set
      asks for each folder once, so a normal run may well answer `DTE_OK` every
      time.  What is fixed here is what the run does with an answer it did not
      read before -- the failures are the ones nobody could see.

81. **A demangled name ends at its parameter list, not at its first `(` (round
    136).**  `split_name()` reads the class and the method out of the name of a
    slot, and for a demangled name it did it by cutting at the first `(`
    (`tail.split("(")[0]`) and then keeping the last word of what was left.
    Both halves of that are wrong for the names a demangler produces for
    operators, and the port wrote names that name nothing:

    * `Dog::operator()` became the method ``operator``,
      `Dog::operator new(unsigned __int64)` became ``new``, and
      `Dog::operator int(void)` became ``int``;
    * `destination_name()` then composed ``Puppy::operator``, ``Puppy::new`` and
      ``Puppy::int`` for a slot matched through a base class, because
      `is_identifier()` accepts all three -- they are plain names, just not the
      names the file has.

    The header says where a demangled name ends.  A name can be demangled in two
    spellings -- `GN_DEMANGLED` "return demangled name" (name.hpp:358), with
    `GN_SHORT` "use short form of demangled name" (:360) and `GN_LONG` "use long
    form of demangled name" (:361) -- and `get_short_name()` and
    `get_long_name()` are the same call differing in that one bit
    (name.hpp:389-396).  The short form is the one that inhibits the types:
    `MNG_SHORT_FORM` holds `MNG_NOTYPE` "Inhibit callc&based" (demangle.hpp:153,
    :201), which is the parameter list the long form adds.  So the parameter
    list, if the name has one, is at the *end* of the text, and the name ends
    where it begins -- and a name can carry a postfix `const` after that list
    (`MNG_NOPOSTFC` "Inhibit postfix const", demangle.hpp:160), which the cut
    takes with the prototype.

    `_method_from_tail()` is now the whole rule, in one place:

    * the call operator is the one name that contains a pair of parentheses, so
      `Dog::operator()` -- and `Dog::operator()(int)`, its long form -- answer
      the method ``operator()``;
    * every other name ends at its first `(` (`operator new`, `operator[]`,
      `operator==`, `speak`), and a postfix `const` after the list goes with
      the prototype;
    * the name is kept whole, not reduced to its last word, which is what turned
      `operator new` into ``new``;

    and what follows is unchanged: `is_identifier()` refuses a name with
    parentheses or a space, so the three operator forms above are counted
    `not_a_name` and nothing is written
    (`test_a_demangled_operator_keeps_its_own_name`,
    `test_a_name_that_cannot_become_a_name_is_refused`), while
    `Dog::speak(void)` still becomes ``Puppy::speak`` as it always did.  The
    port file's ``method`` field records the operator's real name for the same
    reason.

    Round 238 asked the same question of the **class** half of the name, and
    found the two readers of one rule disagreeing: the classifier has written
    `Box<int>::get` since round 236, while the function that guards the port
    tool's composed name split the class on `::` and required every part to be
    an identifier, so `Box<int>` was no class and every slot of a template class
    matched through a base class was counted `not_a_name`.  It is one rule now
    and it reads the name rather than the pieces: `::` is a scope separator
    outside `<>` only, an argument is a name again (so a nested
    `std::pair<int, int>` is read, commas and all), and a part is an identifier
    or a head with arguments -- which refuses `<lambda>` (no head), `Vector<>`
    (no argument) and `Vector<int` (nothing closes it) while accepting
    `Box<int>`, `std::vector<int>` and `Box<std::pair<int, int> >`, the three-
    bracket spelling a demangler uses for a pair.  A **mangled** name cannot
    carry a template argument at all -- the mangling of `Vector<int>` is
    `?$vector@H` -- so the strict rule survives where it belongs, under a name of
    its own, and only the composed demangled name is the wider one.  What the
    wider rule does not decide is whether IDA keeps the characters: that is
    `is_ident()`'s answer, asked by the plan before it writes, and a refusal is
    counted with the name it refused (round 238's `Box< int >` test).

    Round 239 asked the same question of the other half of the same rule -- where
    the *class* of a demangled name ends and its method begins -- and found the
    cut still done with `rpartition("::")`, which takes the last `::` in the
    text.  For a constructor of a nested template that is the `::` of
    `std::pair`: `Box<std::pair<int,int>>::Box<std::pair<int,int>>(void)` came
    back as the class `Box<std::pair<int,int>>::Box<std`, the method
    `pair<int,int>>` and the kind `member`.  Two surfaces were wrong and neither
    said so: the port file's `method` field (what a reader of the file matches a
    build against) named a method the class does not have, and the counter said
    `could not be named here` where the fact is "the constructor of another
    class" -- two different sentences about the same silence.  The cut is
    `_last_scope_cut()`, the depth-aware scan of round 238 applied to the last
    scope, and the short class a constructor's name is compared with is the last
    scope of the whole name.  A name whose brackets do not balance is no
    template and keeps the cut it always had; a name whose only `::` is inside
    its brackets is a class name with no method in it, and answers `other`
    rather than reading `std::pair`'s scope as a class.

    What it does **not** claim:

    * how IDA spells the *deleting* destructors in a demangled name:
      ``Dog::\`scalar deleting destructor'(uint)`` is what the shape looks like,
      the header says nothing about the spelling, and the tool does the safe
      thing either way
      (the text is kept whole and is not an identifier, so it is not written).
      Row 9.82 is the measurement;
    * anything about the *mangled* operators: ``??4Dog@@...`` (``operator=``) is
      still a form this parser does not read, and `rewrite_mangled()` still only
      rewrites ``?name@Class@@`` -- so a mangled operator of another class is
      ``not_a_name``, unchanged by this round.

82. **A "say it once" line is once per database, not once per session (round
    137).**  Four flags hold the sentences the plugin prints once and then stops
    repeating: `dirtree_utils._MKDIR_SAID` (a folder the tree refused),
    `mc_tree._JUMP_WARNED` and `pci_chooser._JUMP_WARNED` (a double-click that
    could not move the cursor) and `pci_chooser._POPUP_WARNED` (a context menu
    IDA refused).  They were module-level sets and dicts, and **nothing ever
    cleared them**, so they lived for the whole IDA session: open a second
    database and the line about its problem was never printed, because the
    first database had already said it.  The sentence is worth one line per
    *run* -- that is what "once" was for, so that a walk over five hundred
    classes does not print five hundred lines -- and the session was the wrong
    scope.

    The header has the question this needs answered.  `get_path()` is "Get the
    file path", ``pt`` is one of `PATH_TYPE_` and `PATH_TYPE_IDB` is the "full
    path of IDB file" (loader.hpp:1069-1072, the enum at :1064); the header
    promises it "never returns nullptr", so the plugin always has a key.  The
    key is asked for afresh each time and not cached: switching databases *is*
    the event.

    `ida_compat.database_key()` is that call, `None`-free and wrapped, and
    `ida_compat.SaidOnce` is a set that empties itself when the key changes:

    * `in` and `add` behave like the set it replaces while the same database is
      open, so the four call sites only lost their dict shape
      (`"said" not in _JUMP_WARNED` instead of `not _JUMP_WARNED.get("said")`);
    * `clear()` is what the harness calls between tests, and what a new
      database does;
    * an IDA that cannot be asked (no `get_path()`, one too old, the offline
      harness) answers ``""`` -- one key for the whole session, which is exactly
      the behaviour before this round, so nothing regresses where the call is
      missing;
    * forgetting is one-way: going back to the first database does not bring its
      old sentences back, and it does not need to -- they were said
      (`test_what_was_said_is_forgotten_when_the_database_changes`,
      `test_a_folder_that_cannot_be_made_is_said_in_the_next_database`,
      `test_a_jump_that_cannot_move_is_said_in_the_next_database`,
      `test_a_key_that_cannot_be_asked_is_one_session`).

    The inventory, so that "per database" is not a new blanket claim: the four
    above are per database now, and later rounds completed it --
    `pci_port._IDENT_SAID`, the `is_ident()` warning of round 99 (item 84),
    and `get_func_colors._CHOOSER_REFUSED`, the unreadable-chooser warning of
    round 100 (item 85), were the last two module-level flags and are
    `SaidOnce` objects now; `msvc_rtti._CANCELLED_SAID` is already cleared by
    `rtti_parser.run()` at the start of every run, so it needs nothing;
    `pci_port._REGISTER_FAILED`, `pci_chooser._REGISTER_FAILED`,
    `pci_chooser._FILTER_FAILED` and `pci_config._WARNED` are about an
    *action* and a *file*, which belong to the session and not to a database,
    and stay as they are.  The same reading fixed one docstring: `ida_compat.reset_cache()` said it was "called
    for every new database" and it is called from `rtti_parser.prepare()`, once
    per parse -- it now says so.

    What it does **not** claim:

    * what a real 9.5 answers `get_path(PATH_TYPE_IDB)` when the session moves
      to another database, or whether the string stays the same when the same
      database is simply re-analysed: row 9.83 is that measurement, and if the
      path were the same for two databases the flags would keep the old
      behaviour (nothing worse);
    * that `get_path()` cannot raise: it is wrapped, and the exception is the
      ``""`` key (the handler is on the silent list as a probe, with that
      reason).

83. **The tree's own answers are read too: `chdir()` and `link()` (round 138).**
    Round 135 read the answer of `mkdir()`, which builds the folders.  Every
    entry in those folders went in through two more calls whose answers were
    thrown away, in `mc_tree.add_item()`:
    ``self.dirtree.chdir(dirtree_path)`` and ``r = self.dirtree.link(inode)``.
    The second is the worse one.  `link()` links into the *current* folder, so a
    `chdir()` that failed left the entry in whatever folder the cursor was on --
    a slot of `Dog` could turn up under the class before it -- and the row was
    in the list, so nothing looked wrong.  A refused `link()` was visible (the
    entry is missing from the tree) and silent.

    Both answer the same enum `mkdir()` does: ``dterr_t chdir(const char
    *path)`` (dirtree.hpp:336) and ``dterr_t link(inode_t inode)`` (:514), the
    C functions behind them (`dirtree_chdir()`, `dirtree_link()`) returning the
    same type.  The success answers are the pair
    round 135 established, `DTE_OK` "ok" (:214) and `DTE_ALREADY_EXISTS` "item
    already exists" (:215) -- an entry that is already linked is in the tree,
    which is what was asked -- and `dirtree_utils.DTE_FINE` is that pair, in one
    place, for the three calls.

    What `add_item()` does now:

    * `chdir()` first: an answer outside `DTE_FINE` means the cursor did not
      move, so `link()` is **not** called (that is the fix -- the entry is not
      put in the wrong folder) and one line says it: "the folder {} could not be
      opened ({}), so {} is not in the tree."
      (`test_a_folder_the_cursor_cannot_enter_says_so`);
    * then `link()`: an answer outside `DTE_FINE` says "the entry {} could not
      be put in the folder {} ({})."  (`test_a_refused_link_says_so`);
    * once per answer and per database (`_TREE_SAID`, a `SaidOnce` of item 82),
      so a tree IDA refuses wholesale prints one line, not one per row
      (`test_each_answer_is_said_once_and_a_new_one_is_said`);
    * the row stays in the list either way: the list is the data, the tree is a
      way to read it, and a row that is missing from the tree is still a row
      (`test_a_tree_that_takes_everything_says_nothing` is the silent case).

    `dirtree_utils.mkdir_answer_name()` became `dterr_name()` for the same
    reason: it names any `dterr_t`, and three calls use it now.

    What it does **not** claim:

    * that a real 9.5 ever refuses either call: the answers are the headers',
      and row 9.81 now asks the same run to write down whether the plugin
      printed one of these two lines.  If it never does, the code is a guard and
      not a fix -- which is the honest state of it;
    * that `chdir()` cannot answer `DTE_ALREADY_EXISTS` for a folder that is
      there: it is in `DTE_FINE` for that reason, and no header sentence says
      which values each call returns.

84. **The last run's report belongs to one database (round 139).**
    `pci_report.LAST_RESULT` is the record the three *Export RTTI report...*
    actions read, and it held the last result of the **session**.  A session
    can open several databases, so after *File > Open* the three actions still
    had the previous database's classes: *Save the RTTI names for another
    database...* in database B wrote a port file of B's name that carried A's
    addresses, and the JSON report of B carried A's rows -- both plausible, both
    wrong, and neither said anything.

    The record now holds the key of the database it came from.  `remember()`
    stores `ida_compat.database_key()` beside the result, and `last_result()`
    answers the result only when that key is the current one:
    `get_path(PATH_TYPE_IDB)` is the "full path of IDB file"
    (loader.hpp:1069-1072, :1064), the same string the said-once flags use
    since round 137, so the answer to "is this database's?" and the answer to
    "is this the same session?" are now one question.  `export_last()` and
    `pci_port._result_for()` ask `last_result()`, and `pci_chooser.activate()`
    asks `export_last()`; round 140 made the open list one database's as well
    (item 85).

    What each does when the report is another database's:

    * *Export...* writes nothing and says why, in a sentence that is not the
      old one: "Nothing to export: the last run was in another database, so
      this one has no report yet. Run PyClassInformer here first."
      (`test_the_report_of_another_database_is_not_exported`,
      `test_nothing_to_export_says_so`);
    * the port actions parse this database first, which is what they do with
      no run at all, and say so (`test_a_result_of_another_database_is_not_reused`);
    * the export action of the result list asks `export_last()` when it has no
      chooser of its own, so it prints the same sentence instead of the one
      that says the plugin never ran
      (`test_the_report_of_another_database_is_not_exported_from_the_chooser`);
    * coming back to the first database makes its result valid again: the
      record is not thrown away, only checked
      (`test_the_same_database_reuses_its_own_result`).

    The round fixed the last flag that was not already per-database:
    `pci_port._IDENT_SAID` (round 99) was still a module-level list, so the
    warning that IDA could not answer `is_ident()` (name.hpp:233) was said once
    per session and stayed quiet in the next database
    (`test_a_name_check_that_cannot_be_asked_is_said_in_the_next_database`).
    Every said-once flag of the plugin is a `SaidOnce` of item 82 now, except
    the ones that are about the session and not about a database: the
    ``msvc_rtti._CANCELLED_SAID`` of a cancelled run, and the four records of
    an action IDA refused or a file it could not write
    (``pci_port._REGISTER_FAILED``, ``pci_chooser._REGISTER_FAILED``,
    ``pci_chooser._FILTER_FAILED``, ``pci_config._WARNED``) -- the menu is the
    session's, and a name that was refused is refused for the whole session.
    (Item 85 closed the last one this list had left out.)

    What it does **not** claim:

    * that a real 9.5 answers a *different* string for two databases: row 9.83
      asks for the four values, and row 9.84 asks what the two export actions
      then do.  If the key never changed, the report is still the old
      behaviour -- nothing worse, and the round fixed nothing there either;
    * that a run cannot outlive its database: the record holds a result object
      whose addresses belong to a database that may be gone.  It is never used
      in another database (that is the check), so a stale object cannot reach
      an export, but it is not released either;
    * that the report of a database is what the plugin *would* parse now: a run
      that is old is still the last run of that database, which is what
      "the last run" has always meant.

85. **The list that is open is one database's too (round 140).**
    Item 84 made the last run's *result* the database's.  The window that shows
    it was not: `pci_chooser.CURRENT["chooser"]` is a reference the module keeps
    so IDA does not collect the list, and `export_action_t.activate()` read
    `chooser.data` whenever it could.  The ``except`` around it only covers a
    dead object ("the chooser may outlive the database it was built from"), so a
    list built in database A and still on screen after *File > Open* to B was a
    list of **A**'s rows: *Export RTTI report as JSON...* in B wrote A's classes
    and addresses into a file, and the dialog said nothing about it.  A session
    where both databases have a class called `Dog` makes that file look like B's.

    `pci_chooser_t` now keeps the key of the database its rows were read from
    (`ida_compat.database_key()`, `get_path(PATH_TYPE_IDB)` --
    loader.hpp:1069-1072, :1064 -- the key of item 82's said-once flags and of
    item 84's report), and `activate()` treats a list of another database as
    *no list at all*: the export then goes the way it goes with no list open,
    `export_last()`, so it says which of the two cases it is -- "the last run
    was in another database, so this one has no report yet. Run PyClassInformer
    here first." or the never-ran sentence
    (`test_a_list_of_another_database_is_not_exported`).  A list of *this*
    database still exports exactly what it shows
    (`test_the_data_keeps_every_row`, the hidden-library class).

    The same round closed the last module-level "say it once" flag that item
    82's inventory had left out: `get_func_colors._CHOOSER_REFUSED` (round 100,
    the `get_chooser_rows()` that answered `False`).  Its comment said the
    answer "is the same for every plugin run of that session", which is a claim
    about the kernel; the run it degrades is one database's -- a database whose
    functions silently kept IDA's default colours -- so it is a `SaidOnce` too,
    and it says its line again in the next database
    (`test_the_next_database_says_its_own`).

    What it does **not** claim:

    * that a real 9.5 keeps the window open when another database is opened:
      row 9.85 is that measurement, and if IDA closes it the guard is a guard
      and not a fix;
    * that the rows on the screen are then wrong in any other way: the list is
      drawn from the result it was built with, and nothing redraws it for the
      new database;
    * that the filter entry (*Hide the library classes*, `filter_action_t`) is
      affected: it toggles the window that is on screen and exports nothing, so
      a stale window still toggles and prints its own line, which is what it
      does now.

86. **The tests pass in any order (round 141).**
    The verification of rounds 139-140 ran the suite once with the modules in
    reverse order, and two tests failed there that pass when `discover` runs
    them alphabetically: `test_facts.TestPlural`'s identity test for the plural
    and `test_apidocs.test_ida_version`.  A test that depends on which module
    ran before it is not evidence, so both were tracked down.

    The first is a decoy that stayed behind.  `pro.h:36` defines the SDK macro
    and IDAPython exports it as ``ida_pro.IDA_SDK_VERSION`` -- a real
    ``ida_idaapi`` has no such attribute, which is what ``test_ida_version``
    checks.  `tests/test_qtutils.py` writes one there on purpose (a decoy the Qt
    code must not believe), and its teardown restored ``ida_pro`` only; two of
    its tests set ``ida_idaapi.IDA_SDK_VERSION`` to ``0`` and ``940`` and left
    it.  Worse, the same two tests *read* it unguarded, so they only passed
    because a test before them in the same class had written one: the module
    was order-dependent inside itself.  `QtTestCase` now keeps whether the
    attribute was there and its value, puts it back or takes it away, and
    ``use_api_sdk_version()`` is the one way a test writes the decoy;
    `harness.reset_modules()` takes any leftover away as well, which is the
    state a real IDA has.

    The second is a reload that only looked complete.  `ida_idaapi.require()`
    *reloads* (py_idaapi.py:60), and `tests/test_ida_9_5_api.py` reloads
    ``pyclassinformer.pci_report`` to show that a module-level record is
    forgotten.  `pci_report` requires ``msvc_rtti`` in its own body
    (pci_report.py:25), so that reload re-executed ``msvc_rtti`` and made a new
    ``plural`` function object, while `pci_annotate` holds the old one in
    ``_plural`` (pci_annotate.py:90).  A real plugin reload requires every
    module in order -- ``pyclassinformer.py:9-17`` loads ``msvc_rtti`` first and
    ``pci_annotate`` last -- and ends consistent; a lone ``require()`` is the
    test's own doing, so the test loads ``pci_annotate`` again in a ``finally``.

    Evidence: the suite is **1408 OK** with `discover` (alphabetical), with the
    modules in reverse order, and in six random orders; the mutations that put
    either leak back are caught by `tests/test_qtutils.py` and by the two-module
    run (3 of 3).

    What it does **not** claim:

    * that the plugin is order-independent: a script that ``require()``s one
      module alone still leaves ``pci_annotate._plural`` bound to the previous
      function object.  It is the same code, so nothing behaves differently, and
      the plugin itself reloads all of them in order;
    * that every order of every *test* inside a module is covered: the six
      random orders are module orders, and unittest keeps the tests of a class
      in alphabetical order.  What the round fixed is the two leaks the reverse
      order found, and the reset now models a real IDA for the decoy.

87. **The sentence that says why a parse is needed (round 142).**
    `pci_port._result_for()` is what the three *Save/Preview/Import the RTTI
    names...* actions call, and when there is no result for this database it
    parses first and says so: "Parsing the RTTI of this database first (no
    earlier run)."  That parenthetical was true while the plugin kept one result
    for the session.  Since round 139 it covers three situations, and in two of
    them it is false:

    * nothing has run in this session -- "no earlier run" is right;
    * the run was in **another database** -- there *was* an earlier run, and
      the analyst just made it (item 84);
    * the run was **here and found no RTTI** -- `run_pci()` remembers ``None``
      then, on purpose, so that the export actions do not hand out an older
      run's data (pyclassinformer.py:91-93), and a run that found nothing is
      still a run.

    `pci_report.no_result_reason()` answers which of the three it is -- ``never``
    when ``LAST_RESULT["time"]`` is unset (no run has been remembered),
    ``other_database`` when the key of item 84 is not this database's, and
    ``empty`` otherwise -- and `_result_for()` prints the matching
    parenthetical: "(no earlier run)", "(the last run was in another
    database)", "(the last run found no RTTI here)".  The three are tested in
    `tests/test_port.py::TestARunBelongsToOneDatabase`, one each.

    The round also learned something about its own evidence.  One of the
    mutations below swaps ``!=`` for ``==``, which changes no byte of the file's
    length, and the check copies the original back within the same second: a
    ``.pyc`` records a source file's size and timestamp, so Python went on
    running the *mutated* bytecode and a probe read "empty" where the source
    said "other_database".  The mutation script now touches the restored file
    and drops every ``__pycache__``; every result below was re-read after that.
    A "caught" that comes from stale bytecode is not evidence.

    What it does **not** claim:

    * that a run which *raised* is told apart from one that found nothing:
      `run_pci()` catches the exception, says "RTTI parsing failed." with it, and
      remembers ``None``; the parse that follows is the same either way, and the
      analyst has already been told why;
    * that the sentence is worth a different wording for the third case in a
      real database: it is the honest one, and row 9.84's *Save the RTTI names*
      step now expects it (the row said "no earlier run" until this round).

88. **A name that is not a member of a class (round 143).**
    The class path of a mangled name is the part before the ``@@``
    (``?speak@Dog@@UEAAXXZ`` -> ``Dog``, ``?speak@Inner@Outer@@...`` ->
    ``Outer::Inner``).  Three shapes have no class path to read, and the port
    used to treat all three as members:

    * **none** -- ``?f@@YAXXZ`` is a plain function; the text between the first
      ``@`` and the ``@@`` is empty.  `split_name()` answered
      ``("", "f", "member")``, and `destination_name()` composed ``Cat::f``:
      a method name for a function that is not a method;
    * **special** -- a special name: ``?0?`` in a funclet thunk
      (``?dtor$0@?0???QEAAXZ@4HA``, and ``?catch$0@...``) and ``?A0x...`` in an
      anonymous namespace (``?f@?A0x1234abcd@@YAXXZ``).  `split_name()` rebuilt
      a class out of the junk (``4HA::?0???QEAAXZ``), and for the anonymous
      namespace it composed ``Cat::f`` as well; `rewrite_mangled()` would even
      rewrite the class *inside* a special name when the source class string
      happened to match it;
    * **template** -- ``?push_back@?$vector@H@@QEAAXAEBH@Z``: a class too, but
      its readable form cannot be rebuilt here (round 122 said so).  *This one
      is a member*, and the round keeps it: only its class is unreadable, and
      the method name is what the port puts under the target class
      (``Cat::push_back``).

    `pci_port.class_path_kind()` answers ``class``, ``template``, ``special`` or
    ``none`` for the components it is given; `split_name()` returns ``other`` for
    ``special`` and ``none`` (so `destination_name()` answers ``not_a_name`` and
    nothing is written for such a slot), `rewrite_mangled()` refuses a path that
    is not a class, and `_class_from_rest()` rebuilds only a ``class``.  The
    four shapes are tested in `tests/test_port.py::TestTheNamesOfAFunction`.

    What it does **not** claim:

    * that a real binary puts one of these in a vftable: no case is known (a
      funclet thunk is called from the destructor's body, not through a
      vftable, and a vftable slot holds a member function).  The round is a
      guard, and this list says so;
    * that the letters after the ``@@`` are read: ``YAXXZ`` says "a function
      without a ``this`` pointer" and ``UEAAXXZ`` says "a public virtual member"
      in the mangling, and this tool reads the *path* and not the calling
      convention, because the mangling grammar is not in the IDA SDK (no header
      documents it, and a table written from memory is not evidence).  Row 9.86
      asks a real IDA what such a name looks like, which is the measurement
      that would make the letters readable.

89. **The functions a document names (round 144).**
    This document explains a fix by naming the function that was fixed.  Two of
    those names were no longer in the code:

    * ``pyclassinformer.run()``, in the paragraph about the two
      ``set_dock_pos()`` answers that were ignored (line 1610 above).  The
      function that makes the tree, floats it and docks it is `run_pci()`, and
      the two calls are in it, at lines 153-168 of that module; the paragraph
      was written before the plugin was given its own module and kept the name
      the function had then;
    * ``mkdir_answer_name()``, in the description of the folder fix (line 3299
      above).  Round 138 replaced it with `dterr_name()`, and the note at line
      3518 says so -- but the sentence that *describes* the fix kept the old
      name, so a reader who greps the document found a function that is not in
      ``pyclassinformer/dirtree_utils.py`` at all.

    Neither is a behaviour bug, and neither can be found by reading the code;
    what finds them is a rule.  `tests/test_docs.py::TestTheFunctionsTheDocsName`
    has four tests:

    * `test_a_document_names_functions_that_exist` reads the README and every
      file of ``docs/`` for a call written ``module.name(``, takes ``module`` to
      be a file of ``pyclassinformer/`` (the folder *is* the list, so a module
      added later is covered the day it is added), and asks for the name where
      the document put it: an attribute of that module, or a method of a class
      the module defines -- the document writes ``pci_chooser.OnPopup()`` for a
      method, which is where a reader would look for it.  It is 157 names over 16
      modules today (17 in the README, 88 in this document, 3 in
      `docs/real-ida-checks.md`, 49 in `docs/inventory.md`), and the failure
      names the line:
      "ida-9.5-api-check.md:1610 names pyclassinformer.run(), which
      pyclassinformer/pyclassinformer.py does not have".  Those five numbers are
      a test of their own,
      `test_the_numbers_of_the_walk_are_the_ones_the_document_states`: it runs
      the same walk over the same documents and compares, because a count in
      prose goes stale silently (round 122) -- and this one had to be corrected
      twice while the item was written;
    * `test_a_name_no_module_has_is_counted_wherever_it_is_written` counts the
      one name that no module has at all, wherever it appears, because the walk
      above cannot see a name written without its module;
    * `test_the_old_name_the_document_keeps_is_still_explained` asks for the
      *replacement* of each kept old name, so an exception cannot outlive the
      sentence that explains it.

    Two names are kept although the code no longer has them: the old name in the
    sentence that records a rename (``mkdir_answer_name()`` became
    ``dterr_name()``, line 3518), and the name this item is about, which has to
    be written down somewhere in order to be fixed.  The exception is a *count*,
    not a hole -- one for the first (the note at line 3518) and two for the
    second (the bullet above and the failure it quotes).  One occurrence more
    fails, so line 1610 cannot quietly go back to the old name.

    That second count exists because a mutation of this round found a hole in
    the first: the walk sees a name that has its module in front of it, and not
    the same name written alone, so writing the old name back into the sentence
    about the folder fix -- the bug of this round, put back -- left the prefixed
    count at 1 and passed.  That is why the bare name is counted by a test of its
    own, and why the count of the walk is written down in a sentence that a test
    re-counts.

    The rule has edges, and they are written down here rather than discovered by
    the next reader:

    * it reads a call, i.e. a name with ``(`` after it.  A function mentioned
      without its parentheses (``pci_port.class_path_kind``) is not checked, and
      neither is a *parameter* name;
    * a name written without its module (``dterr_name()``) is invisible to the
      walk -- the walk cannot count them all, because a bare name is also how
      this document writes the SDK's own (``set_name()``);
    * it does not check that the name is the right one for the paragraph: a
      sentence that describes `plan()` and writes `apply_document()` passes,
      because both exist.  Only a *missing* name is caught -- which is the
      failure a rename leaves, and the one that sends a reader to a function
      that is not there;
    * a name written on a module that is not in ``pyclassinformer/`` (the
      IDAPython modules, the mock's ``ida_name.set_name()``) is out of scope:
      those are the SDK's names, and their check is `tools/sdk_check.py` (§4).

    This round has no question for a real IDA: a name in a document is answered
    by the code, and the test reads the code.

90. **A name that cannot be printed on one line (round 145).**
    A port file is text: this tool writes it from a database, but it can be
    edited, merged or written by another tool, and every name in it is printed in
    a sentence when it cannot be written.  One control character in such a name
    did two things:

    * `looks_like_a_name()` (`pci_port.py`, line 396) answered "this is a name"
      for ``"speak\nsecond"``.  It asks about three characters -- a space, a tab
      and the parentheses of a demangled signature (``_SIGNATURE_CHARS``, line
      148) -- and about nothing else, so a newline passed.  `destination_name()`
      then kept the name *as it is*, which is the one answer that puts no class
      in front of the method, and `plan()` refused it two steps later through
      `name_ida_can_keep()` (name.hpp:233) -- two answers for one kind of file:
      ``"speak second"`` is refused where the name is composed, ``"speak\nsecond"``
      was refused where it would be written;
    * every sentence that names such a name printed it raw, so the Output window
      held a message in two lines, the second one without the ``[PyClassInformer]``
      prefix -- and a base class named ``"Ani\nmal"`` in the file split the
      hierarchy warning (``... derives from ... in the port file and from ... in
      this database``) in the same way.  A sentence that starts with
      ``Warning:`` and ends without it is what a reader quotes into a bug report
      and what a search for the prefix does not find.

    The fix is in two places, and neither is the sentence:

    * a character that cannot be printed is not a character of a name either, so
      `looks_like_a_name()` asks ``name.isprintable()`` as well.  Which
      characters a name may have is a list in ``ida.cfg``, and the authority is
      `ida_name.is_ident()` (name.hpp:233) -- which `name_ida_can_keep()` asks
      before a write; a function whose only question is "is this a name at all"
      must not answer it with a list of three characters;
    * `msvc_rtti.shown()` (line 174) shows a name on one line: every character
      that cannot be printed is written the way Python spells it (``\\n``,
      ``\\r``, ``\\x00``), and everything printable is left alone.  It is used by
      the two branches of `refusal_sentence()` (line 2021) that name a name --
      the third one says how long it is and never shows it -- and by the base
      class names of the hierarchy warning (`_bases_text()`, line 1491).  Round
      147 moved the function out of `pci_port`, where this round wrote it, to
      the module that reads the names: the text report needs the same rule
      (item 92), and two copies of an escaping rule drift apart.  The
      *class* in that warning needs no such help: it is this database's name
      (``entry["class"]`` is the matched class of *this* binary), and a name a
      database holds is a name IDA accepted.

    The printable half is deliberate: a name such as ``speak#1`` or ``名前`` is a
    name this database may refuse (``is_ident()`` says so, and the run counts it
    as *could not be named here*), but it is what the file has, and showing
    ``\u540d`` in its place would be a lie about the file.  What the round
    guarantees is only that the sentence stays on one line -- the four tests of
    `tests/test_port.py` (`test_a_character_that_cannot_be_printed_is_not_a_name`,
    `test_a_name_in_a_sentence_keeps_the_sentence_on_one_line`,
    `test_a_slot_name_with_a_newline_is_not_a_name_here`,
    `test_the_sentence_that_names_a_refused_name_keeps_to_one_line`) hold it
    there, and the second and the third also read every line of a run.

    What is **not** claimed: that a name in a port file can hold a newline in a
    real workflow -- the plugin writes names IDA stores, and IDA stores none of
    these.  The round is about the file being text.  Row 9.87 asks a real IDA the
    one question the model cannot answer for itself: what `is_ident()` says about
    a control character, and what `set_name()` would store.

91. **A row of a port file is about one subobject (round 146).**
    A class with two base classes has two vftables, and the port file carries one
    row for each -- the same class name at two offsets.  The plan matched the
    *class*: `_class_candidates()` answers every row of that class with this
    vftable's slot count, and `_choose()` (`pci_port.py`, line 1342) compared the
    offsets only when there were two or more of them.  One row was therefore
    taken for every vftable of the class:

    * a port file with two rows ("2 vftables") produced a plan that said **3
      vftables can take names**, and the preview counted a vftable the file says
      nothing about;
    * the names of the primary subobject were planned onto the secondary one, so
      the run ended with *two* lines of `Warning: IDA refused the name ...` for
      slots that were never the methods the file named.  Nothing wrong was
      written -- the database's own duplicate check stopped the second write --
      but the sentence blamed the file, and a database that accepts a duplicate
      name would have taken it.  The plan is supposed to be the promise the
      apply keeps (round 122); here the promise was one vftable short of the
      file, and it named methods that these functions do not hold.

    The offset of a row is what says which subobject it is about, and a plan can
    only use it when this database has more than one vftable of the class --
    which is exactly when nothing else can tell two vftables apart (same class
    name, same slot count, same mangled type name).  `pci_port._subobjects()`
    (line 1329) counts them by name; when the count is more than one,
    `_choose()` asks for the row at this vftable's offset and refuses the
    vftable with a sentence when the file has none:

    * "the port file has 1 vftable of Derived (offset 0x0) and this class has 2
      vftables in this database, so those names belong to another subobject;
      this one is at offset 0x8" -- one line per such vftable, under the plan
      line, where every other "cannot" is said;
    * the count is **not** asked for a match through a base class (line 1548):
      there the two offsets belong to two different classes, and comparing them
      would compare nothing.  A sub-class only the newer build has is still
      matched through its base and still takes the base's method names -- that
      is what a sub-class that changed nothing adds to its parent.

    What it does not claim:

    * that an offset identifies a subobject across builds.  Two builds can lay
      out their bases differently; the offsets then agree while the subobjects
      do not, and no list in the file can tell the tool.  What the round fixes
      is the case the tool *can* tell: the file has no row for this subobject at
      all;
    * that duplicate names are harmless.  The duplicate check of the database is
      what stopped the old plan from writing a false name here; a database that
      answers `True` to a name it already holds (a local name, `SN_LOCAL`) would
      have taken it.  The round's point is that the tool no longer plans it.

    Five tests hold it: `test_a_row_is_about_one_subobject_of_a_class`,
    `test_two_rows_of_one_class_go_to_their_own_subobjects`,
    `test_a_match_through_a_base_does_not_ask_the_offset`,
    `test_a_differently_spelled_class_counts_its_subobjects_too` and
    `test_a_second_subobject_is_not_named_after_the_first` -- the last one reads
    the run: 4 renamed, 1 unmatched, no `refused by IDA` line at all.

92. **A name cannot write a line of the report (round 147).**
    The text report is read line by line: a line at column 0 is a vftable, two
    spaces of indentation is its locator, four is a structure of the class, and
    the counter lines of the summary are the ones a reader skips.  The names
    on it are not the plugin's text -- a type descriptor holds the bytes a
    compiler wrote into the binary, a base class descriptor holds another such
    name, and a port file holds text a tool or a person wrote -- and a binary
    can be patched.  `render()` printed them as they were, so a single name
    with a line break tore the report.  A class named ``Dog``, a line break,
    and
    ``    CHD 0x140010000: a fake line`` turned the dump of one vftable into

    * a `vftable 0x... (Dog` line that ends in the middle of a sentence;
    * a `    CHD 0x140010000: a fake line): RVA 0x3128, ...` line, indented
      like a structure block, with an address where a structure block has one;
    * and the same tear on the `TD` line, on the mangled name behind it, on
      both `BCD` lines and on the `hierarchy` line.

    Nothing on the page tells that second line from the report's own: the
    indentation is the one a CHD line has, and so is the shape of the address.
    A name is data; it cannot make a line.

    The CSV and the JSON were never torn -- CSV quotes a field that holds a
    line break, JSON escapes it -- and they must **not** be escaped: a cell or
    a JSON field is the name the database has, character for character, and a
    consumer that matches it against a PDB or another dump needs those bytes.
    So the fix is in the text report, and only there.

    `msvc_rtti.shown()` (line 174) is the rule: a character that cannot be
    printed is written the way Python spells it (``\\n``, ``\\r``, ``\\x00``),
    and everything printable is left alone -- a space, a parenthesis or a
    non-ASCII
    letter is what the name has, and hiding it would be a lie about the
    database.  `render()` applies it where it prints a name: the label of the
    vftable line (the class, and the base class that owns a subobject), the type
    descriptor's name and the mangled name behind it, every base class
    descriptor's name, the `hierarchy` line, the base classes from the types,
    the symbol of a vftable that only a symbol names, and the three lists of the
    verbose dump.  Round 145 wrote the rule in `pci_port`, for the sentences of
    a port file; round 147 moved it to the module that reads the names, because
    the report needs it too and two copies of an escaping rule drift apart.

    What it does not cover, and why:

    * the chooser and the class tree show a name as the database has it.  A cell
      is not a line of a file, and a name with a line break in it is a name the
      analyst may need to copy back;
    * the JSON and the CSV keep the name's bytes, as said above;
    * a printable name passes through unchanged: the rule hides a character
      that cannot be printed and nothing else, or the report would be lying
      about a name IDA may well keep.

    Four tests hold it in `tests/test_report.py`: a class name with a line break
    costs the report no line (the same run with and without it has the same
    number of lines, and no line of the report *starts* with the text of the
    name), a base class name stays in its `BCD` line, the mangled name behind
    the class name is shown the same way, and the CSV and JSON cells keep the
    name with its line break.

93. **A class folder keeps its own class (round 148).**
    The Method Classifier puts each class in a folder whose name is the class
    name -- unless the class name cannot be one: a ``/`` or a ``\`` would start
    a new folder (`dirtree_utils.ensure_dir()` splits a path on ``/``), and a
    name longer than 240 characters is not a folder name at all.  Such a name
    was folded: the separator became ``_``, the long name was cut.  Nothing said
    so, and two classes could end up in one folder:

    * `mc_tree.sanitize_name()` (line 87) turned both ``A/B`` and ``A_B`` into
      ``A_B``, so the two classes of that pair -- a type descriptor can hold any
      byte, and a vftable symbol can spell one -- were listed in one folder with
      both classes' methods, constructors, type descriptors, locators and base
      class descriptors in it (16 entries from two classes in the probe);
    * the tag a too-long name already had did not save it: the digest was taken
      *after* the separators were replaced, so a long ``Long/X...`` and a long
      ``Long_X...`` got the same prefix and the same digest.

    A folder that lists the methods of two classes is worse than a folder whose
    name is not the class name: the tree is read to learn which method belongs
    to which class, and it is where ``mvvm`` and ``mvcd`` put them.

    The rule is now one rule: a folder name is the class name when the class
    name can be one, and a name that had to be changed is tagged with a short
    hash of the name the class *has*, taken before anything was replaced, so the
    hash separates names that the replacement made equal.  ``A/B`` becomes
    ``A_B+<8 hex>``, ``A_B`` keeps ``A_B``, a 300-character name keeps its first
    240 characters and the tag, and the same class always gets the same folder.

    What it does not do:

    * it does not rename the class, a method or a folder's contents: the tag is
      in the folder name only, and a name IDA can keep is never changed here;
    * it does not claim the tag is a checksum a user should verify.  It is there
      to keep two names apart, and eight hex characters of a SHA-1 do that; a
      collision would be a wrong folder, which is the state the round fixes;
    * a name that is only dots (``..``) is left alone: this is IDA's own
      directory tree, not a filesystem, and ``..`` is an entry name in it like
      any other.

    Four tests hold it: `test_a_separator_cannot_start_a_new_folder` (the fold,
    the tag, and the same class twice), `test_a_long_name_with_a_separator_does_not_meet_its_twin`,
    `test_two_names_that_differ_only_in_a_separator_keep_two_folders` (the tree
    itself: two folders, and each class's method in its own), and the three that
    were already there for a short name, an empty name and two long names.

94. **A plan refuses a document whose rows it cannot read (round 149).**
    `pci_port.plan()` is the preview: it matches this database's vftables
    against the rows of a port file and answers what it would write.
    `apply_document()` puts `document_problem()` in front of it, but a script can
    call `plan()` on a document of its own -- and the project's position, stated
    by `test_plan_is_not_fooled_by_a_damaged_file`, is that such a caller gets an
    answer, not an exception: a signature that is not text is "cannot tell"
    rather than a comparison with a number.

    That worked for a damaged *field* and not for a damaged *document*.  A row
    that is a number where an object belongs raised ``AttributeError: 'int'
    object has no attribute 'get'`` out of `plan()`, a document that is a list or
    a string raised the same about ``'list'``/``'str'``, and a ``vftables`` that
    is not a list raised it inside the loop -- while `document_problem()` has the
    sentence for each of them ("vftable entry 0 is not an object", "it has no
    list of vftables", "the document is not a JSON object").

    The rule is now: a field is degraded where it is read, and a document whose
    *rows* cannot be read at all is refused with the sentence, because a plan has
    nowhere to put such a row.  `_unreadable()` asks the question the plan can
    answer -- is it an object, does it hold a list of vftables, is every row an
    object -- and `plan()` returns an answer with ``problem`` and nothing else.
    `format_plan()` prints that sentence instead of a count
    (``Port plan: nothing can take names: vftable entry 0 is not an object.``),
    `apply_plan()` refuses a plan that carries a problem with the same wording
    and returns ``None``, and `apply_document()` returns ``None`` with it.

    What it does not do:

    * it does not make `plan()` a validator.  The marker, the format version and
      the type of every slot stay `document_problem()`'s, and every path that
      writes goes through it; a plan with no problem was still not read as a
      promise that the *file* is a port file of this version;
    * it does not change what a damaged field does: "cannot tell" stays the
      answer for a signature that is not text, and the round keeps the test that
      says so;
    * a plan with a problem says nothing about the slots it never read, which is
      why the sentence is about the document and not about a name.

    Two tests hold it in `tests/test_port.py`:
    `test_a_document_whose_rows_cannot_be_read_is_refused` (four shapes: a row
    that is a number, a list, a string, and a ``vftables`` that is not a list)
    and `test_the_sentence_of_an_unreadable_document_is_the_readers` (the plan's
    line and the apply's refusal word for word).

95. **The options form compiles (round 150).**  A form text IDA cannot parse
    does not fail in Python: `Form.__init__()` records the controls,
    `Compile()` answers, and the dialog that should list the options opens as a
    warning box instead -- ``form: error at %/`` with the format string under
    it -- so the plugin could not be configured at all.  Two rules of
    ``kernwin.hpp:8029-8046`` were broken, both by the "Report only" line of
    round 126:

    * the field id of a checkbox group is given **once**, between the brackets
      that close the group's last item (``<label:C>ID>``: kernwin.hpp:8030).
      The text gave ``{acts}`` three times -- after ``report_only``, after
      ``remember`` and after ``export_report`` -- because "Report only" was a
      framed block of its own *inside* the one group;
    * a group box title belongs to the first item of the box
      (kernwin.hpp:8042).  With the id closing the group after ``report_only``,
      the ``##Actions##`` title of ``rtti`` stood on a later item of the same
      group.

    The fix went back to the shape of the text that ran for years: **one**
    checkbox group, its field id once after ``export_report``, its box title
    ("Actions") on the first item -- which is now the "Report only" checkbox.
    The label lost its colon as well ("Report only, do not change the
    database"), because a field starts its type at its first colon
    (``<label:type:width:swidth:@hlp[]>``, kernwin.hpp:7925-7927).

    The mock read the controls of a form and never its text, so no test could
    see the difference between a text that compiles and one that only
    Python accepts.  `Form.MOCK_check_form()` in
    `tests/mock_ida/ida_kernwin.py` now checks the four rules this plugin
    relies on -- every name is a control, the change callback comes first, the
    id of a group is given once after its last item, the box title only on the
    first item -- and `test_utils.TestTheFormText` holds the dialog's own text
    plus a refusal for each rule.

96. **The string IDA parses, not the one Python writes (round 151).**  Round
    150 fixed the text and believed it; this round compiles the text the way
    IDAPython does and checks *that*.

    `Form.MOCK_compile()` is a model of ``CompileEx()``: ``{FormChangeCb}``
    becomes ``%/``, an item becomes its type and its field id (``C3``), and
    a group becomes the id of the group, written between the brackets that
    close its last item (py_kernwin_askform.py:1150-1180).  The ids come from
    ``Add()``'s numbering -- ``sorted(controls)``, then the items of a group in
    ``sorted()`` order (py_kernwin_askform.py:945-1032) -- which is why the ids
    of the dialog look shuffled rather than numbered in the order of its text.
    `Form.MOCK_check_compiled()` then applies what IDA needs of that string:
    one ``%/`` and no other ``%`` (kernwin.hpp:7916-7920), and for every field
    one colon, which starts its type (kernwin.hpp:7925-7927).

    Three results:

    * the model is not a guess.  Run against IDAPython 9.5's own
      ``CompileEx()`` (``pywraps/py_kernwin_askform.py`` of the SDK, imported
      under the mock ``ida_*`` modules) it produced the same string, character
      for character, for this dialog and for the round-1 text;
    * the round-149 text failed the check twice, independently: the field id of
      ``acts`` three times, and -- with the ids repaired and the label left
      alone -- the colon of "Report only: do not change ...";
    * the text that ran for years passes it, and does so in a test
      (`test_the_text_of_round_one_still_passes`): a check that refuses a text
      IDA accepts would be worse than no check.

    What the round changed in the dialog: "Report only" is the first checkbox
    of the "Actions" box instead of a frame of its own.  Two checkbox groups
    would have framed it, but no example of the SDK has two groups of the same
    type, and the one-group text is the shape that has opened this dialog for
    years; a dialog is not the place to find out.

97. **The dialog's text, compiled by the SDK itself (round 152).**  Round 151
    modelled ``CompileEx()`` in the mock and checked the string that model
    wrote -- but a model can be wrong.  This round added the other direction as
    a check of the script: `check_form()` imports
    ``pywraps/py_kernwin_askform.py`` of the SDK against the mock ``ida_*``
    modules, compiles the dialog's own text with it, and compares the result
    with the model's.

    Three questions, and each is a thing round 149's text got wrong:

    * do the two strings agree character for character?  They do for this
      dialog, so the tests that read the model are reading IDA;
    * does the SDK's own string give every field its own id?  It gives 15 ids
      for 15 fields.  Round 149's text gave the id of ``acts`` three times, and
      the check names that from the *compiled* string, not from the text
      (`tests/test_sdk_check.py` pins it on that string, which is the one IDA
      answered ``form: error at %/`` to);
    * does the string have one ``%/`` and no colon in a label?  It has one
      ``%/`` and no colon.

    What the check does not do is open a dialog: it calls ``CompileEx()``,
    which is all Python does before ``ask_form()``.  Whether IDA then accepts
    the string is what only a real run says -- the point of the check is to
    leave that as the single unknown.

98. **A remembered answer cannot say what the API refuses (round 153).**
    ``pci_config.saved()`` filled a blank config attribute by attribute, so a
    file that said ``report_only`` and ``annotate`` gave a config with both on
    -- the one state the option is defined to exclude, since
    ``pci_config(report_only=True, annotate=True)`` turns the five that write
    off (§72).  A remembered read-only run would then have written to the
    database, and only the dialog hid it: its change callback unticks the five
    whatever the defaults say.

    The answers are handed to the constructor now, in one call, so every rule
    of an option holds for the file too and a rule added later cannot be
    forgotten here.  Three tests in `test_utils.TestTheSavedOptions` say it:
    the file's answers are the constructor's answers for all fourteen options,
    sixty-four files -- the option and the five it turns off, in every
    combination -- are the same comparison, and the dialog opened from such a
    file shows the five unticked and greyed out.  A fourth runs the file
    (`test_ui.TestReportOnlyRun`): on the old code that run renamed a function
    to ``Animal::sub_140001000`` and then printed that no name had been written
    to the database.

99. **A radio button has no "off" (round 154).** `set_default_settings()` wrote
    *both* radios of the search area -- ``self.rdata.selected = not
    config.alldata`` and then ``self.alldata.selected = bool(config.alldata)``
    -- as if each were a checkbox. A radio item is not one:

    * ``selected`` is a property over the group's integer
      (py_kernwin_askform.py:380-393), and its **setter ignores the value**:
      ``self.parent.value = self.pos``. Writing ``selected = False`` therefore
      *selects* the item;
    * the positions are assigned by ``CompileEx()`` in the order the items
      appear in the text (:1147-1151), so ``rdata`` is 0 and ``alldata`` is 1
      for this dialog;
    * the group's value *is* the ``ctypes`` argument handed to IDA
      (:202-217), so it decides what the box shows and what ``Execute()``
      returns.

    The second assignment was therefore the one that counted, for every run:
    the dialog opened on "All data sections" although the default and the saved
    answer are "only .rdata", and a user who pressed OK without touching the
    search area got ``alldata=True``.

    The winner is set now, and only the winner. The mock had the same mistake
    in its own shape -- one ``selected`` flag per item -- so no test could see
    it; it keeps a group value, a position per radio item and a bit per
    checkbox (``_MOCK_Group``, ``_MOCK_Radio``, ``_MOCK_Check``, with the lines
    of the SDK above in their docstrings). Three tests say what the dialog
    opens on -- the default answer, both answers, and the file a saved ``false``
    is read from -- and one presses OK and reads the returned config.

    The `controls` check keeps the two from drifting apart again: it writes the
    same six things to the SDK's controls and to the mock's (the radio written
    ``False`` is the second of them) and compares every answer -- the group's
    integer, both radios, three checkboxes. It reports **0 differences** on this
    tree, and the mock of round 153 -- one flag per item -- is caught on two of
    the six steps.

    The strongest reading is the plugin's own code on the SDK's own objects:
    taking the text and the controls of the dialog, building them with the
    SDK's ``Form`` (``CompileEx()`` and all), and calling ``set_default_settings()``
    unbound with that object as ``self`` gives the search area's integer 0 and 1
    for the two answers, and all fourteen checkboxes right; the same call on the
    code of round 153 gives 1 -- *All data sections* -- for the default answer,
    which is the bug, reproduced by the SDK's classes rather than by a model of
    them.  No test can hold that (it needs a checkout of the SDK); `controls` is
    the part that runs every time, and row 6.9 of `docs/real-ida-checks.md` asks
    a human for the one thing neither can see -- the box a real IDA draws.

    The model had a second thing wrong about the same mistake: it gave the form
    its controls in the constructor, while the SDK's constructor only *remembers*
    them and ``Compile()`` is what creates the attributes
    (py_kernwin_askform.py:1203). A dialog that set its defaults before
    compiling therefore worked in every test and had nothing to write to in
    IDA. The model compiles like the SDK now, and swapping the two lines of the
    dialog's constructor is caught by twenty-five tests instead of none
    (round 156).

    A check that cannot run has to say so, and the first version of this one did
    not: pointed at the tree of round 153 it raised ``AttributeError: 'Form'
    object has no attribute 'search_area'`` out of the script, because a mock
    without a group control cannot be asked the second question at all. It
    reports "a form of the model cannot answer for its controls" and exits 1 now
    (round 155), which is the same rule the `form` check learned when a silent
    pass was one of its mutations.

100. **A name that is not a number (round 164).** The `constants` check compared
    integers and *skipped* every other uppercase name of the model in silence,
    which is the one way it could miss the defect round 163 found by hand:

    ```python
    class Choose(object):
        NOTHING_CHANGED = (0,)     # the SDK says 0 (kernwin.hpp:3715)
    ```

    A tuple is not an integer, so the model's value was never compared with the
    header's -- and the model's own answer to the "which index did the chooser
    change" question was a tuple where IDA has a scalar.  Nothing in the suite
    could see it either: the plugin's own `(Choose.NOTHING_CHANGED, )` equaled
    `((0,),)`, which is the right *shape* for the example's return value.

    The check accounts for every uppercase name now.  It partitions them -- 269
    integers, 39 values that are not numbers -- and when the SDK gives a number
    under a name the model gives something else to, that is a disagreement with
    a line of its own:

    ```text
      NOTHING_CHANGED          ida_kernwin.py:526 model is a tuple, header 0x0
    ```

    Pointed at the model of round 163 (with the tuple put back) it reports that
    line and exits 1; on this tree it reports **0 of them where the SDK has
    one**, and `tests/test_sdk_check.py` holds both answers and the partition
    itself against a two-file stand-in for the SDK.  The 39 names are the
    records the tests read (`MESSAGES`, `CHOSERS`, `NAME_CHARS`,
    `_CHOOSER_CALLBACKS`), and none of them shares a name with a number in 9.5
    -- which is *why* the question has an answer at all: a name that is both
    cannot be a record.

101. **Six handlers that said nothing, and the sentences they say now (round
     165).** The census above is a walk of the coverage data: every `except`
     body the suite never entered.  It listed 21 after round 164, 15 of them
     silent -- `pass`, a `return`, a value defaulted -- and the list that is
     supposed to hold those, `tests/test_silent_handlers.py`, read
     `pyclassinformer/` and stopped there: `pyclassinformer_plugin.py`, the file
     IDA loads, was never walked, and five of the six handlers this round
     closed are in it.  Each guards a call the plugin cannot repair, and each
     now says which call it was:

     | the call that fails | what a user would otherwise lose | what it says now |
     | --- | --- | --- |
     | `load_custom_icon()` refuses the PNG | the seven entries have no icon, and no file is named | `[PyClassInformer] Warning: the icon {} could not be loaded ({}). The entries are there without it.` |
     | the watch of a previous load will not `stop()` | a timer that goes on calling into a copy of the plugin that is no longer loaded | `[PyClassInformer] Warning: the timer of a previous load could not be stopped ({}). It keeps calling what it was left with.` |
     | `setattr` on `ida_kernwin` is refused | the report has one line less, and the reader cannot tell why | `PyClassInformer: the answer of create_menu() could not be recorded (%s); the report will not say which answer it gave.` |
     | `qtutils.enable_toolbar_t()` raises | the toolbar button stays greyed out forever | `PyClassInformer: the toolbar hook could not be installed (%s); the button in the toolbar stays greyed out.` |
     | `update_action_icon()` raises | the entry has no icon, and the hook fires on every update | `[PyClassInformer] Warning: the icon of the action {} could not be set ({}). The hook stays and tries again.` |
     | `UI_Hooks.hook()` raises at import | the menu entry never gets the icon that was loaded for it | `[PyClassInformer] Warning: the hook that gives the action its icon could not be installed ({}). The menu entry has no icon.` |

     Two of them are said with `ida_kernwin.msg()` and four with `print()`,
     which is not a choice but the company they keep: the two in
     `make_the_menu()` and `attach_to_menu_and_toolbar()` stand next to
     sentences that use `msg()` (§5), and the rest are on the load path, where
     `print()` already writes the version banner.  The icon update is the one
     that must not repeat: that hook fires on every update of the action list,
     so it says its line once per database through a `SaidOnce`
     (`_ICON_SAID`, which forgets the line when another database is opened),
     and the hook stays hooked so a later update can still set
     the icon -- which is what the sentence promises.

     `tests/test_ui.py::TestWhatTheLoadSaysNow` has one test per line.  Each
     makes the one call that handler guards raise and asserts the sentence
     (`load_custom_icon()`, the watch's `stop()`, `setattr` on `ida_kernwin`,
     `qtutils.enable_toolbar_t`, `update_action_icon()` twice, and
     `UI_Hooks.hook()`), because a handler whose failure the model cannot
     produce is a handler nothing holds: on the code of round 164 all six tests
     fail.  The walk of the silent handlers reads `pyclassinformer_plugin.py`
     as well now; the six that speak are not on its list (a message is not a
     silence), and the entries it gained are the six the file still has -- two
     `fallback` (`_file_date()`, `_version()`) and four `cleanup` (a previous
     load's name, `__del__`, and the teardown's two) -- so the list says 98
     handlers in 73 functions, and a handler that starts speaking still fails
     the test until its entry is removed.

102. **The inventory of what is missing, as a check (round 166).**
     [docs/inventory.md](/docs/inventory.md) was written in round 163 by walking
     the source four ways and reading every hit.  A walk a person runs once is a
     paragraph, and the paragraph was already behind: nothing re-ran it, and it
     never mentioned the twenty parameters the code accepts and does not read.
     `tools/inventory_check.py` runs six walks and holds every hit against a
     list of answers (round 167 added the sixth, the call graph -- item 103 --
     and round 172 found this table still listing five):

     | Walk | What it finds on this tree |
     | --- | --- |
     | `bodies` | 12: three callback bodies of the tree, eight constant properties of the symbol-only stand-in, and the chooser's `OnInit()` |
     | `parameters` | 16: the arguments IDA's own interfaces hand over (dirtree, the action handlers, the form, the plugmod), and the stand-in's two signatures |
     | `comments` | 19 `#` comments that use the words an admission is made with -- nine are admissions (round 233 added the one above the warning for the functions no class owns, round 272 two in the port file's row: a list whose end check raised may run into the next structure, and the two addresses a whole list does not have), seven are the report saying a list may be long, three matched a placeholder or a plain fact (round 194 added `might`, `i think` and `sometimes` to the words) |
     | `literals` | 19: eight integer default arguments and eleven integers a comparison holds something to -- the boundary a `len()` is compared with, the width of a member, the bitness of a segment (round 196 added the second shape; it found no unaccounted number, only unaccounted *classes* of them) |
     | `strings` | 9 string literals compared in two places or more: the vocabulary of `library_state()`, `entries_not_drawn()`, the port's verdicts |
     | `reach` | 52 definitions no line of the package reads: 20 `chooser_t` callbacks, 3 dirtree callbacks, 4 `activate()`, 2 UI hooks, 7 protocol methods, 16 seams a test is the only caller of |

     Every hit needs a sentence saying why it is right or where the doubt is
     settled, and §9 of that document is written by
     `python3 tools/inventory_check.py counts --update` -- so the table cannot
     fall behind the source, and a hit with no answer is an exit 1:

     ```text
       ? pyclassinformer/qtutils.py get_qver -- not on the list
     inventory: 127 findings, 126 accounted, 1 unaccounted, 0 stale, ...
     ```

     That line is the round's control: a `pass` body added to the tree in a
     place nothing else watches is caught by the walk and by nothing else (the
     silent-handler list only sees `except` bodies).

     The walks found four arguments that this code accepted and never read --
     `rtti_parser.run(icon)`, `rtti_parser.prepare(force)`, `pci_report._addr()`
     and `lib_classes_checker.does_class_match_regex_ptns(ptns)` -- and all four
     are gone, with the caller updated and the paragraph of §3 of the inventory
     saying which.  They are the ones that were *worse* than dead code: a
     parameter is a promise that the argument matters, and `run(icon)` carried
     the icon two hops from the plugin and dropped it, where the chooser and the
     tree were already being handed it directly.

     What the walks do not see, and the document says so where it matters: the
     call graph (§4, plus the hygiene rule that a module-level name nothing
     reads fails the suite), the literals that name a fact of the format rather
     than a bound (§5), and the docstrings -- a docstring is documentation, and
     "not a guess" is a sentence the plugin is allowed to write.

     **The lines, since round 255.**  A third question is neither the source nor
     a run but the document: `check` also reads every line §1, §5 and §6 cite.
     Those three tables hold 102 citations, 133 of which are written as a line
     number with no file name -- the shape `tests/test_docs.py` skips, because it
     reads the citations that name their file.  The rule is four
     questions per citation: the file is one of this repository's, or the
     citation is the SDK's and `sdk_check.py`'s question; the line is a line of
     it; the line is inside the definition of the name the row writes beside it,
     or on the line that gives a constant its value; and, in §5, the number is on
     the line the row is a row about.  It found ten stale citations -- round
     255's paragraph in §8 of the inventory names them -- and
     `inventory_check.py lists` is the same reading as one screen: the four
     lists, the rows, and the citations.

103. **The call graph, as a walk (round 167).** Item 102's fifth question was
     the one round 163 had answered by hand: *what is defined and read by
     nothing?*  The hand answer had nine rows.  As a walk over the package it
     has **fifty-two**, and they are not dead code -- almost none of them is
     read by a line of Python at all, because the thing that reads them is IDA
     or the interpreter:

     | What calls it | How many | Where the caller is |
     | --- | --- | --- |
     | `chooser_t`'s callbacks | 20 | `py_kernwin_choose.py:281-418` -- IDA calls the method of that name |
     | `dirtree_t`'s callbacks | 3 | `dirtree.hpp:314` -- the tree calls it |
     | `action_handler_t.activate()` | 4 | `kernwin.hpp:5030` -- the context is the one §9.2 says is not read |
     | `ui_hooks_t` | 2 | `updated_actions` (`kernwin.hpp:876`) and `ready_to_run` (`:666`) |
     | the interpreter | 7 | `in`/`len()` of a `SaidOnce`, `repr()` of two views, the timer's `__call__`, two `__del__` |
     | a test, through a seam | 16 | §9.6 names the test of each |

     The walk is the one that cannot be replaced by reading: a callback that IDA
     calls by name and a function nobody calls are the same text.  It is also
     the one that found the two weakest rows of the file: `can_use_qt()` and
     `get_qver()` are called by nothing but their own test, and their row in
     §9.6 is the whole of their documentation -- they stay because deleting them
     deletes the only check that a session without Qt answers `False` and
     `(0, 0)`, which is what an IDALib run does.

     `tests/test_inventory_check.py` holds the walk on a throwaway tree: a
     definition nobody calls, one called by name, one called as an attribute,
     and a callback no line calls (a finding, and the reason the walk exists).
     When the walk landed (round 167) the whole tree was 108 findings, 108
     answered, 0 unaccounted, 0 stale; the count is `counts`' now (§9 of the
     inventory, written by the tool), because a round that adds a finding would
     leave a sentence like this one naming the number it had before (round 198:
     it said 108 long after the walks had stopped answering 108).

104. **The two files of open questions, held together (round 168).** Item 66's
     table ends in a column of *questions*, and `docs/real-ida-checks.md` is
     where each one becomes a numbered row -- 138 of them, `9.90` the newest.
     §6 of `docs/inventory.md` is the shorter table of the same doubts, and its
     last column says which row settles each one.  Round 168 made that link a
     gate, `python3 tools/rows_check.py check`, on three invariants:

     * the row ids are contiguous per section and appear once -- a row
       renumbering by hand changes the meaning of every citation of it;
     * every `row N.M` named by a document, a test or a tool exists in the
       checklist -- a citation of a row that is not there is a promise to the
       reader that nothing keeps;
     * every row of §6 names a row, or says `nothing`.

     The third rule found this repository's two oldest loose ends on its first
     run.  "The dock rows of `real-ida-checks.md`" pointed at a file rather than
     at a row (the row is 9.68), and "a real binary where two prefixes fit"
     pointed at nothing at all: `method_classifier.py:242` names a class after
     the longest prefix that matches a symbol, and no row asked what the guess
     picks when two prefixes fit.  Row 9.90 now does, with the expected answer
     (`FooBar`, not `Foo`) and the shape of the binary that asks it.

     The same round found the README quoting "of the 135 rows there" two rounds
     after the file had 137.  The number is now read out of the README and
     compared with the checklist by
     `test_the_readme_quotes_the_number_of_rows`.

105. **Five handlers that could not be entered, and what four of them answered
     (round 169).** The census of item 101 counts the `except` bodies the suite
     never entered: 15 after round 165, 9 of them silent.  The round took five of
     the nine, and it is worth separating what it did from what it found:

     | Handler | How it was settled |
     | --- | --- |
     | `method_classifier.py:14` -- no `ida_dirtree` (IDA 7.4/7.5) | `tree_categorize` is `False`, held by loading the module again with the module blocked |
     | `method_classifier.py:17` -- no `dirtree_t.find_entry()` (7.6) | `tree_categorize` is `False`, held the same way with the method deleted from the mock's class |
     | `pyclassinformer_plugin.py:1149` -- a teardown step raises | the other four steps still run and the menu still goes away |
     | `pyclassinformer_plugin.py:1154` -- `free_custom_icon()` refuses | nothing is reported, and the teardown finishes |
     | `msvc_rtti.py:1082` -- `data.decode("utf-8", "replace")` raises | **removed**: `bytes.decode()` with `errors="replace"` cannot fail on the bytes, only on a bad encoding *name*, and the name is a literal |

     The last row is the reason this item is about a *walk* and not about a
     reader: a `try` around a call that cannot fail reads as care, and nothing
     but the coverage data says it is dead.  It is the fifth removal of the
     file's §3, and the first one the coverage walk found rather than the
     parameter or the call-graph walk.

     Two of the five were cases the mock could not make before because they only
     happen on an *older* IDA: the folder tree the categorising needs arrived in
     7.6 with `dirtree_t`, and `find_entry()` did not come with it, which is the
     reason `tree_categorize` exists at all.  The two teardown handlers are the
     last two steps of an unload, so a step that raises is the only way to reach
     them -- and the point of the test is that the *rest* of the teardown still
     happens.

     Round 170 took the three of `qtutils._menus()` the same way round 158 took
     the title one: a stand-in `QApplication` whose `instance()` raises, whose
     `allWidgets()` raises while `topLevelWidgets()` still answers, and a widget
     whose `__class__` raises so that `isinstance()` cannot answer -- a
     *wrapper* that fails is not a Qt that is not there, and each handler says
     which of the two it is.

     What is left in the group is 7 handlers, 1 of them silent:
     `RTTICompleteObjectLocator.__init__()` guards a run of `get_32bit()` reads,
     and the mock's `get_32bit()` never raises (it reads the fake image).  That
     handler is now a row of the doubt table and row 9.91 of the checklist
     rather than a number in a count: a locator whose bytes cannot be read is a
     real-IDA question, and the answer the code gives is written down there
     (`tdea = BADADDR` is refused by the check after the read).

106. **The last three silent handlers, and the one that is a question (round
     170).** The census of item 105 ended with 10 handlers, 4 of them silent: the
     three of `qtutils._menus()` and one of `RTTICompleteObjectLocator.__init__()`.
     The three were closable the way round 158 closed the title one -- by making
     the *wrapper* fail, not by making Qt disappear:

     | Handler | What the test makes fail | What the code answers |
     | --- | --- | --- |
     | `_menus()` line 186 | `QApplication.instance()` raises | `None` -- "no menus", not "no Qt" |
     | `_menus()` line 194 | `allWidgets()` raises, `topLevelWidgets()` answers | the menus are still found |
     | `_menus()` line 200 | a widget whose `__class__` raises, so `isinstance()` cannot answer | the widget is skipped, the rest are not |

     The third is the interesting one: `isinstance()` on a SWIG/Shiboken wrapper
     can raise, because `__class__` is looked up on the object.  A widget the
     kernel will not describe is not a `QMenu`, and one unanswerable widget may
     not lose the others.

     What remains is one silent handler, and this round did not close it: it
     *moved* it.  (It was closed after all, and the reason given here for not
     closing it was wrong: see item 126.)  `RTTICompleteObjectLocator.__init__()` defaults every field
     before it reads (`sig = 0`, `tdea = BADADDR`), so a locator whose bytes
     cannot be read is refused by the check after the read; the mock's
     `get_32bit()` never raises, because it reads a fake image that always has
     the bytes.  The way to enter that handler is a database whose locator is
     half readable, which is row 9.91 of the checklist and a new row of the
     doubt table -- so what used to be a number in a count is now a question
     with an answer written next to it.

107. **The open doubts, as one script to run inside IDA (round 171).** Six rows
     of `docs/real-ida-checks.md` are open doubts about this code rather than
     questions about IDA, and §6 of `docs/inventory.md` names the same six:
     9.37, 9.39, 9.68, 9.89, 9.90, 9.91.  A row is prose a person has to turn
     into a session; `tools/ida_probe.py` is that session:

     | Row | What the probe prints |
     | --- | --- |
     | 9.37 | the kernel version, whether `GCRF_ALL` and `get_chooser_rows()` exist, and the answer for the Functions chooser |
     | 9.39 | `apply_tinfo()` with `TINFO_DEFINITE` and with `0`, on a type named `RTTICompleteObjectLocator` |
     | 9.68 | the navband widget, then `set_dock_pos()` twice |
     | 9.89 | the four `RTTI*` types by type id, before and after the reader deletes one |
     | 9.90 | every mangled function name, to compare with the class names of the report |
     | 9.91 | six dwords at the cursor, the fields of a locator |

     Nothing in it asserts.  Each block starts with the `[row 9.x]` it answers, so
     a report can be filed without guessing which question was asked, and a probe
     that cannot be answered in this session says why and lets the next one run --
     a session is worth more than one answer.

     The gate grew the fourth invariant with it: every row §6 names must have a
     probe, and every probe must be a row.  That is what makes the doubt table
     mean something -- a doubt cannot enter it without the evidence standing next
     to it -- and `tests/test_rows_check.py` compiles the script, because a
     syntax error in a file that only runs inside IDA would be found by a person,
     in IDA, at the worst moment.

108. **The Python 3.8 floor: what the gate checked, and what the README said
     (round 173).** The README promises "none of the standard-library names
     added after 3.8 is used", and `tests/test_hygiene.py` held it with nine
     names -- `removeprefix`, `removesuffix`, `bit_count`, `pairwise`,
     `nextafter`, `lcm`, `graphlib`, `zoneinfo`, `ExceptionGroup`.  Two things
     were wrong with that, and only one of them was the size of the table:

     * it matched the bare name, whatever the receiver -- so *adding* the names
       it was missing would have refused `os.walk()` and `ast.walk()`, which are
       older than the floor, because `Path.walk()` (3.12) shares the word;
     * nine names is not "the names added after 3.8": `functools.cache`,
       `math.ulp`, `math.exp2`, `itertools.batched`, `ast.unparse`,
       `asyncio.to_thread`, `random.randbytes`, `hashlib.file_digest`,
       `sys.monitoring`, `datetime.UTC`, `enum.StrEnum`, `typing.Self`,
       `typing.override` and `importlib.resources.files` were all absent.

     The round rewrote the rule as three tables: `LATE_MODULES` (a module that
     arrived later, however it is imported), `LATE_ATTRIBUTES` (a call on *that*
     module -- `("math", "lcm")`, `("importlib.resources", "files")` -- resolved
     through the file's own imports, so a local variable called `math` is not the
     module), and `LATE_NAMES` (the names that cannot be anything else in this
     tree).  That is 22 attributes, 3 modules and 9 names, and the tree is clean
     under all of them.

     The README now says what the gate does rather than what the table looks
     like: a floor of *names and syntax*, not a run, and qualified by the
     receiver, with the reason (`os.walk` is not `Path.walk`).  A claim a test
     cannot hold is a claim that drifts; this one is now the size of the test.

109. **Two functions the SDK documents and the model did not have (round 175).**
     Round 171 wrote `tools/ida_probe.py` -- six questions as one script to run
     inside a real IDA -- and nothing had ever *executed* it: the gate compiled
     it, held that every §6 doubt has a probe, and stopped there.  Round 175 ran
     it against `tests/mock_ida/`, and two of the six probes died on their first
     call:

     | Probe | The call | In the SDK |
     | --- | --- | --- |
     | 9.37 | `ida_kernwin.get_chooser_obj("Functions")` | `kernwin.hpp:7438`, an inline over `ui_get_chooser_obj` |
     | 9.90 | `idautils.Functions()` | `idautils.py:201`, a generator of entry points |

     Both are documented, both were missing from the model, and neither is used
     by the plugin -- which is exactly why nothing had noticed: the surface walk
     checks that every name the *model* defines exists in the SDK, not the other
     way round, and a name only the tools use never reaches it.  A probe that
     raises in the session it was written for is worse than a missing row, because
     it looks like an answer.

     The model grew both (`get_chooser_obj()` answers from the choosers the tests
     built, `Functions()` filters `image.IMAGE.funcs`), and
     `tests/test_ida_probes.py` now runs every probe where no IDA is: each must
     answer, each must print the `[row 9.x]` it belongs to, and the rows they
     answer must be the rows §6 names -- six when this round wrote it, seven
     since round 189 added the probe for row 9.92 (item 136).  That is the
     gate the probe needed from the day it was written -- "it only runs
     inside IDA" was a reason to test it against the model, not a reason not
     to.

110. **The suite looking at itself (round 176).** Every round of this series
     asked a question of the *code*; none had asked one of `tests/`, which is
     1650 tests and the only thing that says the code works.  Three ways a test
     can be there and check nothing:

     | The shape | The walk | Found |
     | --- | --- | --- |
     | two tests with the same body | the bodies as normalised syntax trees, so a rename or a docstring cannot hide a copy | **one pair**, and it was this campaign's own |
     | `assertEqual(x, x)` | an assertion with two literal arguments that are the same tree | none |
     | a `test_` method defined twice in a class | the class body, in order -- Python keeps the *second*, so the first disappears | none |
     | a skip | decorators and `skipTest()` calls, read from the tree | none |

     The one pair was `TestTheRows.test_the_last_row_may_stop_where_it_likes`
     and `TestTheCitations.test_a_citation_of_a_row_that_exists_is_quiet`: byte
     for byte the same body, `assertEqual([], self.problems())`, and the first
     one's name promised something it never checked -- that a row appended after
     the last one is not a hole.  Round 168 wrote both.  The test now appends the
     row and holds the silence, which is what its name says.

     `tests/test_the_tests.py` holds all four.  The skip walk had to be written
     twice: the first version searched the *text* for `skip` and flagged itself,
     because the file names the markers it looks for -- so it reads decorators
     and calls from the syntax tree instead.

111. **The pointer width nobody had asked about (round 177).** 241 of the
     suite's fixture builds are 64-bit and 11 are 32-bit, and all eleven are in
     `test_rtti`, `test_ida_compat`, `test_utils` and `test_ida_9_5_api`.  The
     JSON/CSV/text report, the port file, the comments and the result list had
     never parsed a 32-bit database.  That is the shape of an *unknown* rather
     than of a doubt: nobody had asked, so nobody knew.

     `tests/test_both_widths.py` asks it, and separates what may differ from what
     may not:

     | May differ | Must not differ |
     | --- | --- |
     | every address, `imagebase` (`0x400000` / `0x140000000`), `architecture` | the classes, their methods, the hierarchy paths and the base-class counts |
     | the locator's signature, 1 on x64 and 0 on x86 | the summary counts of the whole run |
     | `self` -- a 64-bit locator has `pSelf`, a 32-bit one has not | the rows of the CSV, the text report and the JSON |
     | | the class names of the port file |

     The answer was that the code was right: the same three classes and five
     methods come out at either width, the summary is identical, and every writer
     writes the same rows.  The round's value is that this is now *held* rather
     than assumed -- and that the two fields which encode the width (the
     signature and `pSelf`) have a test that would fail if the code ever guessed
     one for the other.

112. **The gates' own command line (round 178).** The four offline gates are
     this campaign's whole verification apparatus, and their answer is an exit
     code. Nothing had ever looked at one. Coverage of `tools/` was 78%, and the
     407 unrun statements were bunched in the four `main()` bodies — the argument
     parser, the summary line and the exit status, which is to say exactly the
     part that says *green* or *red*. A gate that has stopped gating is the worst
     defect this repository can have: the suite stays green, the numbers stay
     plausible, and the only thing lost is the thing that was supposed to be
     checked.

     `tests/test_the_gates.py` runs each gate twice: once on this checkout, where
     it must exit 0 **and** print a summary that agrees with an independent count
     taken in the test, and once on a copy with one deliberate break, where it
     must exit 1 and say what it saw. The breaks are the four ways a document can
     rot:

     | Break | The gate that must see it |
     | --- | --- |
     | a citation of a row that is not in the checklist | `rows_check` |
     | a function nothing calls | `inventory_check` |
     | a sentence no test reads | `sentences` |
     | a row deleted from the middle of the checklist | `rows_check` |

     Also held: an unknown command is a usage error (exit 2) in every gate, and
     `sdk_check` refuses a directory that is not the SDK (exit 2). Its checks
     themselves need an ida-sdk checkout, which the offline job does not have:
     until round 229 they were the one part of the apparatus a hand run covered,
     and the drift this file's own `calls` row shows (329 where the script said
     331, `79` where it said 77) is what that cost.  They are a job of their own
     now (`.github/workflows/sdk.yml`), pinned to the commit below and running
     `sdk_check.py ... all`, so the summary lines and the prose table are read on
     every push.

     Two defects the round found and fixed:

     * `sentences.main()` and `sdk_check.main()` took no `argv`, unlike the other
       three, so neither could be called in-process with explicit arguments — the
       two gates least testable were the two that were never tested;
     * writing the breaks into the test, the first draft put a citation
       of a row that does not exist, a sentence and a row id into a file that
       the gates read —
       `rows_check` complained that the test cited a row that is not there, and
       `sentences` counted the new sentence as read by a test. Both are built at
       run time now, and the comments say why.

     Tools coverage went from 78% to 79% (373 of 1955 statements unrun instead of
     407) -- measured, as §7's figures are, by hand with
     `python3 -m coverage run --branch --source=tools -m unittest discover -s
     tests`; what the round bought is not the lines but the fact that the four
     exit codes are now some test's business.

113. **Names that are not ASCII (round 179).** MSVC mangles a non-ASCII
     identifier as UTF-8 bytes inside `. ?AV...@@`, and nothing in the suite had
     ever used one.  Asking found two defects that had been in plain sight, both
     of the same shape — a string measured in characters where the C side
     measures bytes:

     * `tests/fakepe.py` sized a type descriptor with
       `header + len(mangled) + 1` and then wrote `mangled.encode("utf-8")`.
       For ASCII the two agree.  For `日本語クラス` the name is 13 characters and
       25 bytes, so the fixture wrote past the block it had reserved and the
       parser read back `.?AV日本語ク` — four characters of the name.  Any test
       that had used such a name would have been testing a truncated one;
     * `pci_port.MAX_NAME_LENGTH` was compared with `len(name)`.  `MAXNAMELEN`
       is 512 *with the trailing zero* in a `char` array (name.hpp:26), so what
       fits is 511 **bytes**: a name of 300 Chinese characters is 900 bytes and
       no `char[512]` holds it.  The refusal sentence now says bytes, and
       `name_too_long()` is the one place the measure is written down.

     What was already right, and is now held: the report, the CSV, the text and
     the port file carry a non-ASCII name whole, JSON included; `is_ident()` is
     still the only authority on the characters of a name (the model's
     `ida.cfg` is ASCII, so `日本語クラス` is refused with "would be stored with
     '_' in it here"), and the two refusals are two different sentences — the
     characters and the length are not the same complaint.

     `tests/test_outside_ascii.py` holds all of it in twelve tests, three of
     which fail on the previous round's code (the fixture's cut name, its
     mangled string and the writers that carried the cut name).

114. **Every way a port file can be refused (round 180).** `document_problem()`
     is the gate in front of the write: a report, a file of saved options or
     another tool's JSON has to be refused *before* a name is written, and the
     sentence has to say what is wrong.  It has seventeen refusals, and five of
     them had never been reached by the suite — the format version, the list of
     vftables, an entry without a class, an entry without slots, and an entry
     whose slot count is not the number of its slots.

     Asking turned up a defect of a kind this module already warns about in its
     own words.  The row numbers are checked with an explicit
     `isinstance(..., bool)` guard — "True is an int in Python, and a flag is not
     an address" — but the two **version** checks had no such guard:

     * `document_problem()` accepted `"format_version": true` as version 1,
       because `True == 1` and `True > FORMAT_VERSION` is false;
     * `document_from_report()` did the same, and the report then fell through to
       a *later* refusal, so the sentence named the wrong thing.

     `is_a_version()` is now the one place the rule is written down, and both
     read it.  `tests/test_port_file_checks.py` holds one case per refusal (the
     seventeen), the round trip (the port file of a real parse is a port file),
     the four shapes a version must not take, and a gate that counts the
     `return`s of the source and requires the table to reach every one — so a
     refusal added later cannot be added without a case that reaches it.

     `document_problem()`'s five unrun statements and `document_from_report()`'s
     one are covered now: 148 missed statements (was 153), 168 partial branches
     (was 173), 5814 statements in total with `is_a_version()`.

115. **What counts as a test reading a sentence (round 181).** The walk of
     `tools/sentences.py` collected every string constant of `tests/` as
     evidence — and a docstring is a string constant.  So a paragraph *about* a
     sentence could keep it "read" forever, and one line had been living on
     precisely that:

     * `report_menu_entries()`' header, `the entries of this session:`, is
       asserted by no test.  What named it was a docstring of `test_ui.py` that
       describes the bug which used to print it;
     * after docstrings stopped counting, the line fell to *partly* — and the
       twelve letters the walk matched came from `"not an icon of this
       session"`, an unrelated phrase.  That is the weakness the walk accepts on
       purpose (twelve letters), and it is a warning about reading its number as
       a promise.

     `docstrings()` now collects them out of the tree before the walk, and
     `test_sentences_tool` holds the rule with a stand-in repository: a sentence
     whose only match is a docstring is **not at all**, not "whole".  The real
     gap is closed with a real assertion (`test_ui.py` now asserts the header
     inside the test that runs `report_menu_entries()`), so the totals are
     unchanged — 140 sentences, 98 whole, 25 partly, 17 explained — but the 98
     are 98 assertions rather than 97 and a paragraph.

116. **The documentation's own copy of the numbers (round 181).** The block
     near the top of this document is a verbatim copy of what the ten checks
     print, and `sdk_check.py counts` compares it line by line with a fresh run.
     Round 175 grew the model by two names and two functions; the block kept
     saying **611** names, **271** callables and **119** module-level functions
     while the checks said 613, 273 and 121.  Five rounds shipped with a gate
     that was failing, and the reason nobody saw it is the worst kind: the run
     was read through `tail -3`.

     Two of the three stale figures are counts of the model itself, which need
     no SDK at all.  `tests/test_the_gates.py` now holds them -- the surface
     count and the module-level function count are recomputed from
     `tests/mock_ida/` and compared with the numbers the document quotes -- so
     the drift that started this cannot come back without a red test.  The third
     figure (the callables compared with a documented signature) still needs the
     SDK, and stays where it was: the hand run.

     The block is rewritten from the checks with
     `python3 tools/sdk_check.py counts --sdk <sdk>/src --update`, which is what
     this round did.

117. **Seventy-two handles nobody closed (round 181).** Running the suite with
     `-W error::ResourceWarning` printed seventy-two `unclosed file` lines:
     seventeen in `tools/sdk_check.py` (`open(path, ...).read()` in the readers)
     and eight more in the tests.  On Windows -- where IDA runs -- a leaked
     handle keeps the file locked until the garbage collector gets to it, and a
     run that prints seventy-two warnings is a run whose warnings nobody reads.

     `sdk_check.read_text()` is now the one reader of that tool, every test that
     read a file wraps it in a `with`, and `test_hygiene` grew the rule:
     `unclosed_handles()` walks every Python file of the repository and reports
     an `open()` that is neither a `with` item nor immediately `.close()`d.
     There are none left, and the run with `-W error::ResourceWarning` is clean.

     Round 245 read that last sentence again, and it was the wrong kind of true.
     `python3 -W error::ResourceWarning -c "open('/etc/hostname')"` exits **0**
     and prints `Exception ignored in: <function ...>` with the
     `ResourceWarning`: a handle nobody closed is collected in a `__del__`, a
     warning raised there goes through `sys.unraisablehook`, and `-W error`
     does not reach it.  The run was clean, and the command that said so could
     not have said anything else -- not for the seventy-two handles of this
     round, and not for a new one.  What holds the rule now is
     `tests/run_tests.py`: it runs the suite inside
     `warnings.catch_warnings(record=True)`, collects the garbage at the end,
     and returns 1 with the count and each `unclosed file` line.  The step
     stays as the second net -- a `ResourceWarning` raised outside a destructor
     *is* an error there -- and item 147 records what it did and did not do.

118. **A rule that could never match, and the check that asked the wrong
     question (round 182).** `pyclassinformer/lib_classes.json` ships 485 exact
     class names, one prefix (`std::`) and no regular expressions -- 486 when
     the round began.  One of the 486 was `"_AFX_COLOR_STATE "` — with a space
     at the end, next to the entry it was meant to be.  A class name comes from a mangled name and has no
     space at either end, so that rule matched nothing: dead data in a file a
     person edits by hand.

     The check that exists for exactly this —
     `test_the_shipped_rules_file_is_usable` — asked
     `assertTrue(value.strip())`, which refuses an entry that is *all*
     whitespace and accepts one that merely has some.  One word short, and the
     padded rule lived in the file unnoticed.  Both are fixed: the entry is
     gone, the assertion is `assertEqual(value, value.strip())`, and a test now
     holds what the file is about — a rule with padding is a rule that can never
     match (the checker matches whole names, so `"_AFX_COLOR_STATE "` answers
     only for the string with the space, which no database produces).

119. **The spelling job that failed on every push (round 182).** The repository
     carries `.github/workflows/codespell.yml`, which runs codespell on every
     push and pull request with `ignore_words_list: struc`.  Nothing in the
     repository has ever run it — and codespell 2.4.3 on this tree exits **65**:
     eleven findings, of which

     * `ptd` is `ptr_type_data_t`, the local variable of `_ptr_to()`
       (`ida_compat.py`), and `pTD` in `tests/fakepe.py` is the same word;
     * `referers` is not a typo at all: it is the key of report version 1, which
       the README and the tests quote *on purpose* when they say the misspelling
       became `referrers`.

     So the job has been red on every push since those words were written, and
     the only thing that could have noticed is a person running codespell.  The
     ignore list now names all three, with the reason for each in the workflow
     itself, and `test_hygiene` holds the contract that can be held offline:
     the list is exactly those three words, the job still runs on push and pull
     request, and **every ignored word is still in the tree** — an exception for
     a word nobody writes any more is a stale exception, which is how the
     padded rule of item 118 survived too.  `codespell --ignore-words-list
     struc,ptd,referers` now exits 0.
120. **A paragraph written twice (round 182).** The prose of §8 of
     `docs/inventory.md` is one paragraph per round, and round 181 wrote two:
     the same story, once long and once short, side by side.  Nothing read it --
     the number block below it is a walk's output and is compared, but the
     prose above it was a person's account and was trusted.  The two are one
     paragraph now, and `test_each_round_has_one_paragraph_of_the_prose` reads
     §8 for a round named by two paragraphs, which is the same shape as the
     duplicated key of round 82 and the stale number of round 181: a copy that
     no gate compared with its original.  The same round had also added its
     column to the table of §7 twice, once with the figure it had before the
     round's last two tests (1688) and once with the figure it ended on (1692);
     `test_the_table_of_rounds_has_one_column_per_round` now holds the header
     and the width of every row.
121. **A file that says which version it is, and a reader that never asked
     (round 183).** `pci_config.save()` writes
     `{"format": "pyclassinformer-options", "format_version": 1, ...}` and
     `remember_export()` writes the same shape with `pyclassinformer-export`.
     Neither reader looked at `format_version`: `saved()` and `export_dir()`
     checked the marker and the payload and applied whatever version the file
     declared.  Two machines, one plugin folder, one of them updated: the newer
     copy writes a version the older copy does not know, and the older copy
     applies it to its own option names as if they still meant the same thing.
     The port file and the report have had a version check since they first had
     a version (with the `True == 1` guard of item 118's round); these two files
     had none.  Both ask now -- `is_a_version()` refuses a flag, a missing
     version is refused, and a version other than 1 is refused with the number
     it found and the number this reads -- and four tests write such a file and
     read the refusal.

122. **The only picture of the options form, six boxes out of thirteen (round
     183).** `images/config.png` showed the dialog with `rtti`, `exana`, `mvvm`,
     `mvcd`, `rnvm` and `rncd`, labels that begin "Display extra analysis result
     (IDA 7.7 or later)"; the form has had `report_only`, `summary`, `verbose`,
     `annotate`, `pdbsyms`, `remember` and `export_report` since long before,
     and no document linked the image any more.  It was abandoned rather than
     corrected, and nothing noticed, because nothing read the `images` folder or
     the links to it.  The image is gone and two tests hold what can be held: no
     image is left without a document that shows it, and every local link
     (`/images/...`, `/docs/...`, the icon) names a file that is there -- letter
     for letter, because a wrong case is a file on macOS and no file on Linux.

123. **The manifest nobody read (round 183).** `ida-plugin.json` is what the
     README's installation section tells a user to copy beside the plugin for
     IDA 8.5's plugin manager, and nothing in the repository parsed it, compared
     its `name` with the plugin's, checked that its `entryPoint` names a file
     that exists and defines `PLUGIN_ENTRY`, or noticed that it declared no
     `version` at all -- while the plugin prints one on load, writes one into
     every report and offers it to the menu.  It declares `version` 1.1 now, the
     same constant the reports carry, and a test of the hygiene module reads the
     manifest and the two source files: the descriptor version is 1, the name is
     `wanted_name`, the entry point is a top-level file with a `def
     PLUGIN_ENTRY(`, the version is `pci_report.PLUGIN_VERSION`, and the
     installation section of the README names both files.
124. **A test that failed when the clock crossed a second (round 183).** The
     suite failed once, on a test that had nothing to do with the change being
     run: `test_the_four_versions_give_the_same_report` parses one binary at IDA
     7.6, 8.4, 9.0 and 9.5 and holds that the four reports are the same except
     `ida_version`.  A report also carries `generated`, which is
     `time.strftime("%Y-%m-%dT%H:%M:%SZ")` -- one second of resolution -- so four
     parses that straddle a boundary differ in a field no version has anything
     to do with, and the test fails with nothing wrong with what it tests.  It
     did, once, while this round's own change was being verified, which is how
     it was found.  `generated` is out of the comparison now and is checked for
     its shape instead, and `test_only_the_clock_and_the_version_may_differ`
     holds the property the comparison was reaching for: of two reports of one
     result only the clock may differ, and the test makes the clock move rather
     than sleeping for it.
125. **Three names the code does not have (round 184).** The inventory cited
     ``get_version()`` -- "the plugin's", in the table of hard-coded numbers --
     ``menu_state()`` twice in the table of words that travel, and ``_verdict()``
     once, all with the confidence of a line number beside them.  No module has
     any of the three: the plugin's version is printed by `_version()`, the menu
     state is the answer of `entries_not_drawn()`, and the verdict is
     `_rename_verdict()`'s (its row pointed at `pci_port.py:2299-2307`, which is
     `_ida_owns_name()`'s body).  A reader who trusts a citation like that
     learns nothing and cannot tell it from one that is right.  The three are
     corrected, with the lines that hold the real functions, and
     `test_every_call_the_inventory_names_is_a_call_of_this_repository` reads
     every ``name()`` the inventory writes: either this repository defines it or
     the test names it.  The walk of item 89 was the closest thing to this
     check, and it only ever saw ``module.name(``.

126. **The handler the document said could not be entered (round 184).** Item
     106 ended with one silent handler and the sentence "the mock's
     `get_32bit()` never raises, because it reads a fake image that always has
     the bytes", so the only way in was said to be a real database (row 9.91).
     That was wrong twice over: the mock's `get_32bit()` is a *name* a test can
     replace, and the suite has replaced it since round 159 -- the two tests
     beside the new one do exactly that to make a hierarchy descriptor
     unreadable.  A test now raises it at a locator's `signature` field: the
     class that locator named is gone from the report, nothing is printed, and
     the count of `except` bodies no test enters drops from seven to six with
     **none** of them silent.  What row 9.91 still asks is the question the
     model cannot answer -- whether a real IDA ever hands back a *half-read*
     locator, and what its six dwords are -- and that is what the probe prints.
127. **The list that explained nothing, and the typo it let through (round
     185).** `sdk_check.py constants` accounts for every uppercase name of the
     model: a number that agrees, a number that disagrees, a number this SDK does
     not have, or a value that is not a number.  The third group was printed as
     one line of names -- eight of them -- and the check exited **0**.  A name in
     that group is not necessarily the model's own: ``KIND_COD`` for
     ``KIND_CODE`` is unresolvable in exactly the same way, so a misspelled IDA
     constant could sit in the model with the gate green, and the eight that were
     right looked no different from the one that would have been wrong.  Proved
     before it was fixed: a ``KIND_DATAA`` added to the model was reported as "9
     not found in a header" and the check still passed.  The eight are a table
     now -- `UNRESOLVED`, each with its reason: ``BADADDR`` and ``BADIDX`` are
     typed casts (`ea_t(-1)`, `uval_t(-1)`) the header reader does not evaluate,
     the four ``KIND_*`` are the model's own item kinds, and
     ``MOCK_EXECUTE_RESULT`` and ``WAIT_CALLS`` are the model's own knob and
     counter.  A name off the table fails the check, an entry that resolves again
     fails it too (a stale answer), and three tests hold the table, its reasons,
     and both directions.

128. **The walk that could not see a class inside a class, and the list that
     explained nothing (round 186).** `sdk_check.py surface` asks the question
     `constants` does not: which names does the *model* have that the SDK has
     never had.  Two things were wrong with the answer.  The walk read the
     module body and *one* level of a class body, so `ida_kernwin.Form.
     FormChangeCb`, `.RadGroupControl` and `.ChkGroupControl` -- classes inside
     a class -- were never compared at all: renaming `RadGroupControl` to
     `RadGroupContorl` in the model left the report at "613 names, 90 not in the
     SDK" and exit 0, because the misspelt name was not in the list to begin
     with.  And the 90 names it did print were one comma-joined line with no
     reason and no exit code of their own -- the list had grown from 84 to 90
     over rounds 137 to 154 with no gate noticing, and a name the plugin invents
     (`ida_bytes.get_32_bit`, proved the same way, "91 not in the SDK", exit 0)
     joined it as the 91st item of a line that always passes.  The walk descends
     now (through `if`/`try` and class bodies, not into function bodies), which
     makes it **616** names, and every missing name is classified by a stated
     rule with its evidence printed: **private** (a leading underscore -- the
     model's own copies of IDA's rules), the double's **`MOCK_`** names, a
     **module** of the model (`image`, `structstore`), a member of the model's
     own **database**, or a **record something writes to** (the write is named:
     `MESSAGES` is appended to in `tests/harness.py`).  Two names are a table
     with a reason -- `IDB_PATH`, the path the tests move the session to, and
     `NAME_CHARS`, a rule rather than a constant -- and nothing is explained for
     free: a bare `NAME =` is what a constant's own definition looks like, and
     `module.NAME = f` is how a test swaps a function out, so neither counts as
     evidence that the name is a record.  The header search reads code, not
     comments now: a comment is where a near miss gets written down ("there is no
     `get_32_bit` here; the name is `get_32bit`"), so a mention used to make a
     name the model invented look like one the SDK has.  The summary is "90 of
     them not in the SDK, 0 of them unexplained (26 private, 5 double, 1 module,
     27 database, 29 written, 2 table)", an unexplained name or a stale table
     entry exits 1, and eight tests hold the walk, every rule, the comment rule,
     both directions and the real model.

129. **A paragraph whose numbers were five rounds old (round 186).** The answer
     to item 31 -- what the callables the check cannot resolve are made of --
     quoted **214**, **151** and **63**: the figures of the round that wrote it.
     The block near the top of this document said 224, 173, 39 and 12, and
     `counts` compares the §1 table rows with that block and nothing else: this
     paragraph sits in §4, ten lines below the block, and no gate read it.  The
     figures are the block's now, and
     `tests/test_docs.py::TestTheUnresolvableParagraph` checks that every number
     the paragraph bolds is a number the block's `signatures` line prints.

130. **Two lists of the same option (round 187).** The options travel through
     four lists that had to agree and were compared by nothing. `OPTIONS` is
     what `save()` writes and what the dialog's fill loop walks; the class
     `__init__` is what the README table, the "every option has a test that
     leaves its default" walk and `show()`'s call are derived from; and the
     dialog's ids are a third list, thirteen checkboxes in `ChkGroupControl`
     plus the two radios of `search_area`, which is the fourteen options and
     not thirteen.  The form's ids were pinned by a length and a first name, and
     `OPTIONS` by nothing at all -- a name added to the constructor and not to
     the tuple is an option that is never written to `pci_options.json` and
     never filled in the dialog, and the suite stayed green when one was added
     to prove it (the tests that noticed were about the README and about tests
     setting every option, not about the two lists).  Three claims are pinned
     now: the checkbox ids are `OPTIONS` without `alldata`; the radio group is
     `("rdata", "alldata")`; and `OPTIONS` is the set of the constructor's
     parameters, with `dirtree` not among them (it says whether this IDA has
     `ida_dirtree`, and `show()` reads it from the saved answers).  This is the
     list of names that the inventory used to defer, and it is closed.
131. **The file that says what will run, and nothing read it (round 187).**
     The repository had one workflow, `codespell.yml`, and its ignore list was
     wrong until round 182 read it by hand; nothing ran the 1730 tests, the six
     walks, the rows check or the sentences check on a push at all, and no test
     read a workflow file.  `.github/workflows/tests.yml` runs the suite -- once
     as it is and once with `-W error::ResourceWarning` -- and then the four
     gates that need no SDK, one step each, so a red run names a gate (round
     268: three runs of the suite and ten gate steps, and the list of them is
     in `tests/test_workflows.py`, held both ways).  The SDK
     comparison is deliberately not there: it needs a 30 MB checkout that is not
     vendored, and a job that half-runs it would be a gate that says green when
     it did not run.  `tests/test_workflows.py` holds both files: every file has
     a name, a trigger and jobs; every `run:` is `python3` and a script that is
     in the repository (past the option in front of it); nothing installs or
     downloads anything; the list of gates is the documented list, in order; the
     SDK comparison is not claimed; the spelling job's three words each still
     have the comment that says why; and the two files use one version of each
     action (the spelling job's `checkout@v3` was a runner GitHub has retired).

132. **The suite passed only in the order it is written in (round 188).** The
     1731 tests were run in the order the files and the classes happen to be
     written in, and nothing had ever run them in another one. A shuffled run
     (`tests/run_tests.py --shuffle`, seed 7) failed in four places, for three
     different reasons. `test_export_actions_are_available` read
     `ida_kernwin.ACTIONS` without registering the three entries it looked for:
     the mock keeps `ACTIONS` across a reset -- in IDA they belong to the
     session, not to the database -- so the test passed wherever another test
     had registered them first, and `test_unregistering_removes_them` leaves
     them gone. `test_the_failure_names_the_frame_it_happened_in` (and its
     neighbour in the same class) replaced `rtti_parser.run` and then called
     into the plugin: the plugin's modules load each other with
     `ida_idaapi.require()`, which *reloads* what it is given
     (`py_idaapi.py:60`), and the reload re-creates the classes -- a module
     imported for the first time *after* the patch replaces the class the patch
     was applied to, so the replacement was silently ignored and the run
     succeeded. `TestTheParsersOwnFallbacks` patched the member-type pass and
     used the five RTTI structures the test written before it happened to have
     registered in the database; after a test that left another layout there,
     `create_struct()` takes its "conflict" branch and leaves `tid` at
     `BADADDR`. Three fixes, each saying what it relies on: `reset_modules()`
     loads every module of the package first, so the imports a test makes are
     no-ops and what it replaces is what runs; the actions test registers its
     three entries; and the fallbacks test registers the structures once before
     it patches. The order is a gate now: `--shuffle` prints the seed it used
     (`--seed N` reproduces it), `.github/workflows/tests.yml` runs the suite
     that way after the two fixed-order runs, and five tests in
     `tests/test_workflows.py` hold the runner and the step -- the same seed is
     the same order, another seed is another one, no test is lost, the workflow
     runs it, and a `--seed` that is not a number is one sentence and exit 2
     rather than the `IndexError` of the line that reads it (the same defect as
     item 133, in the script the whole suite runs through). What a shuffled run proves is that one order works, not
     that every order does; the file order hid four tests for as long as it was
     the only order, and it can hide the next one only until the next seed.

133. **Three tools, pointed at a folder that is not the repository (round
     188).** `rows_check.py`, `inventory_check.py` (both `check` and `counts`)
     and `sentences.py` read the repository they are pointed at with `--root`,
     and a root where the document was not written yet -- or the wrong root
     typed by hand -- ended in the `FileNotFoundError` of the first `open()` or
     `listdir()`: a Python traceback with a line of the tool in it, which says
     nothing about the folder the person named. `sdk_check.py` had answered a
     folder that is not the SDK with one sentence since it was written, and the
     three read-only tools answer the same way now: the file it wanted, and
     exit 2 (`rows_check.py: error: /tmp/x does not look like the repository
     root: docs/real-ida-checks.md is not there`). Eleven tests hold the three
     (`missing()` names the file, the command exits 2 with the sentence and no
     traceback, and the default root of this repository is complete), and the
     `check` of the inventory also names the package it walks and the plugin
     file, which are read before the document is.


134. **The probe that could not ask its own row, and the lines of the tools no
     run entered (round 189).** Coverage of `tools/` had been measured once, in
     round 178 (78%), and never again. Measured again it was 82%, and the five
     tools were not the same shape at all: `rows_check.py` 95%, `sentences.py`
     93%, `ida_probe.py` 87%, `inventory_check.py` 98% -- and the unrun lines
     were the branches a *person* relies on. The worst of them was not a gap
     but a defect: `ida_probe.py` asked `get_chooser_rows(chooser, GCRF_ALL)`,
     two arguments, while the documented form is `(cri, chooser, what)` -- "out
     parameter first", item §1's own row, and the plugin's calls pass it
     (`get_func_colors.py:50`, `:59`). In a session with a Functions window open
     the probe for row 9.37 therefore raised `TypeError`, which the wrapper
     around every probe turned into "the probe itself failed in this session" --
     a line no row asks for. The early return above it ("no Functions chooser in
     this session; open it and run again") is what every run had printed, so the
     wrong call had never been made by anything, in the tool that exists to
     answer row 9.37. It passes the out-parameter now, reports the answer *and*
     the row count, and a test opens a Functions chooser in the model to run it.
     The same measurement found the rest of the empty branches, one test each:
     the wrapper that keeps one failing probe from hiding the five behind it
     (no test had made a probe raise), row 9.39's two `apply_tinfo()` calls
     (nothing registered the structures, so it stopped at "run the plugin
     first"), row 9.90's list of mangled names (the fixtures' functions are not
     mangled, so the loop never ran), the three `return []`/`return {}` of
     `rows_check.py` for a tree with no §6 and no probe script, its
     "§6 names no row that settles it" -- the rule of round 168 and a line of
     the tool no test had entered -- the default (report) mode of
     `sentences.py`, which is the mode a person runs it in, `--verbose`,
     `inventory_check.py main ["counts", "--update"]`, `without_block()` on a
     document without the two markers, a parameter defaulted to `None` or `True`
     (not a bound), and a package file `tokenize` refuses. `tools/` is 85% now,
     the four tools that need no SDK are 99%, and what is left is
     `sdk_check.py` at 78%: its input is a 30 MB checkout of the SDK, the suite
     has a two-file stand-in for it, and the only thing that runs the rest is
     `python3 tools/sdk_check.py all --sdk <sdk>/src` by hand (two functions are
     never entered at all, the shim that loads the SDK's own pywrap fragment).

135. **The gates' own silence, which nothing read (round 189).** The rule of
     round 54 -- every `except` whose body only passes, returns, breaks or
     continues is on a list, with a category that says why silence is right --
     read `pyclassinformer/` and the file IDA loads. The five tools that say
     everything about the package were not read at all, and six of their
     handlers are silent: `tests/harness.py`'s "there was no state file to
     remove", `inventory_check.py`'s "this file does not tokenize", and four in
     `sdk_check.py` -- an SDK file that does not parse, an integer expression
     the evaluator cannot read, a pywrap that does not parse, and, the one that
     matters, a file of the *model* that does not parse: the check that says
     every name the model exposes is in the SDK would have compared fewer names
     and reported nothing. They are a second table in
     `tests/test_silent_handlers.py`, with the same three rules (every one
     listed, no entry stale, a known category), and a fourth that the walk finds
     the six. What keeps the model one harmless is written down with it: the
     suite imports every file of `tests/mock_ida/`, so a syntax error there
     fails the suite before this check is reached.

136. **`get_chooser_rows()`'s second parameter: a caption, or a chooser
     object (round 189).** The defect row 9.37's probe hid was the arity of the
     call (two arguments where `kernwin.hpp:7457-7462` has three), and the fix
     made the *types* visible: the header names that parameter `const char
     *chooser_caption`, while `get_func_colors.py:50` and `:59` pass what
     `get_chooser_obj()` answered -- a `void *` object, per `kernwin.hpp:7438`.
     IDAPython's wrapper decides which of the two it accepts, and the SDK tree
     does not say: `py_kernwin.hpp` has no `get_chooser_rows`, `apidoc/
     ida_kernwin.py` is a 624-line index rather than signatures, and only
     `api_contents.brief` lists the name.  So the question is written down
     instead of guessed at, as row **9.92** of `docs/real-ida-checks.md`, with a
     seventh probe: it asks both forms in one session and prints what each
     answered.  The model cannot settle it either, and that is recorded with the
     row: `CHOOSER_ROWS` is keyed by the object the tests build, and the
     `GCRF_ALL` path answers `True` with no rows for a key it does not hold, so
     a mock run shows the row count and nothing more.  What the row would mean
     if only the caption works is written down too: the colour detection of
     every run has been falling back to the default colours, and the plugin has
     been saying so once (`get_func_colors.py:22-35`).
137. **A probe that no run runs (round 190).** `tools/ida_probe.py` has two
     lists of the same seven questions: the decorators ``@probe("9.92")``, which
     say what evidence a row of the checklist has, and the ``PROBES`` tuple,
     which is what ``main()`` iterates.  Every gate read the first:
     `rows_check.py` builds ``{row: function}`` from the decorators, and
     `tests/test_ida_probes.py` counted the sections of the run against
     ``len(PROBES)``, so a probe written and forgotten was counted by one and run
     by the other, and nothing compared the two.  It is the same shape as the
     defect round 189 found *inside* a probe -- a line no run enters -- one level
     up, and it would have printed a report with a row's evidence missing.  The
     fix is a fifth invariant of `rows_check.py`: every decorated function is in
     ``PROBES``, every name in ``PROBES`` is a decorated function, none twice,
     and a script with no tuple says that none of its probes runs.  The runtime
     half is a test that walks the file's syntax tree and compares the function
     names with ``run.function.__name__`` -- the wrapper now keeps
     ``run.function`` beside ``run.row``, so a tuple can say what it runs.

138. **The last Python in the repository that no walk read (round 190).** The
     rule of round 54 (every silent ``except`` on a list, with a category) grew
     one folder per round: the package (54), the file IDA loads (165), the tools
     (189).  What was left was the suite itself -- ``tests/*.py`` and
     ``tests/mock_ida/*.py``, 53 files -- and four of their handlers say
     nothing: two in the model (``tinfo_t.add_udm`` and ``set_udm_type`` keep the
     size a member already has when the type handed in has no ``size_bits``), a
     reader in `test_apidocs.py` that skips a package file that does not parse
     (the suite imports every module, so a syntax error fails there first), and
     a ``tearDown`` in `test_the_sentences.py` (a ``term()`` that raises while
     IDA shuts down must not turn a passing test into an error; the teardown's
     own steps have their tests).  They are a third table with the same three
     rules, and the rule that keeps the story from repeating: **every ``.py``
     file of the repository is read by one of the three walks**, so a fifth
     folder cannot be forgotten.  A silent ``except`` in a test is the worst
     place for one -- it is a test that can stop testing and go on passing.

139. **Three tests that asserted nothing (round 190).** Not a defect the walk
     finds but the other end of the same question: the suite said "must not
     raise" three times and stopped there.  ``test_qtutils``'s failing ``unhook``
     held only that ``__del__`` was quiet, which a destructor that did nothing
     would also pass -- it now holds that the unhook was *tried* and that a hook
     it could not remove is still reported as installed; ``test_rows_check``'s
     "the real probe script compiles" compiled a file whose probes might never
     run, and now also holds that it runs them (item 137); and
     ``test_ui``'s destructor replaced the entry owner with one that raises and
     asserted ``True`` -- it now holds that the owner was *asked* and that the
     menu entry is still registered, because a teardown that stopped on its
     first question may not have taken anything down on its way out.

140. **Two colours written twice (round 190).** ``DEFAULT_GEN_COLOR`` and
     ``DEFAULT_LIB_COLOR`` are named once (`get_func_colors.py:11-12`) and
     spelled again as decimal literals in five default arguments of four other
     modules (`mc_tree.py:224`, `:559`, `method_classifier.py:361`,
     `pci_chooser.py:253`, `:429`).  The copies agree, and the *reason* they are
     copies is worth writing down: a signature cannot ask the session whether the
     theme is dark, so the default is the **light** colour, chosen per session
     only by ``default_colors()`` -- which is what the plugin's own callers pass
     (`pyclassinformer.py:135-142`).  The modules are not imported into each
     other for this (the load order IDA's ``require()`` chain gives them is not
     worth a shared import for two numbers), so a test holds the five equal to
     the names instead, and a second test holds that the dark colour is *not* a
     default anywhere.
141. **A test that passes only in the order it was written in -- again (round
     190).** Round 188 fixed four of them; this round's additions changed the
     draw of `--shuffle` and seed 1 failed on a fifth.
     `TestReportWithoutRTTI.test_export_returns_none` reads `LAST_RESULT`, the
     *session's* memory of the last run (`pci_report.py:76`), and it had no
     `setUp` at all: `harness.reset_modules()` is what empties that memory
     (`harness.py:111-113`), so the test was green only when no test before it
     had run the plugin.  In the other order `export_last()` found a report,
     exported it, and left `/tmp/never.json` behind -- a test that wrote a file
     and asserted nothing about the state it depends on.  It now says that the
     session is empty (one `reset_modules()`, the call the rest of the suite
     makes) and asserts that no file appears.  Seeds 1 to 10 are green.  The
     lesson is the one round 188 wrote down, in another place: a test that reads
     state the harness keeps for the whole session has to *say* what that state
     is, and the suite already had the one call that says it.

142. **Ten definitions no run had executed (round 191).** The call-graph walk of
     §9.6 of `docs/inventory.md` answers "who reads this name", and that is the
     wrong question for a method whose name another function also has -- which is
     exactly how `RTTICompleteObjectLocator.get_refeas()` survived every round
     since 163.  The right question is "did any measured line ever execute this
     body", and it can be answered exactly: a syntax tree says which statements
     belong to which definition, the coverage JSON of a full `tests/run_tests.py`
     says which lines ran, and a definition whose every statement line is
     unmeasured is one no run has taken -- docstring, branches, return value and
     arguments all unproven at once.  The answer was **ten**:
     `ida_compat.SaidOnce.__len__`, `ida_compat.StructInfo.__repr__`,
     `mc_tree.my_dirspec_t.update_parent_dir`, `mc_tree.my_dirspec_t.rename_inode`,
     `msvc_rtti.RTTIStruc.get_members`, `msvc_rtti.RTTICompleteObjectLocator.get_refeas`,
     `pci_chooser.export_action_t.update`, `pci_chooser.pci_chooser_t.OnClose`,
     and the plugin's `exec_pci_action.activate`/`.update`.  One of the ten was
     dead code and is gone (§3 of `docs/inventory.md`, and the removal is a row
     of the script's `FIXED` list); nine were right, ten tests call them now, and
     the measurement itself is a command -- `python3 tools/inventory_check.py
     executed --coverage /tmp/cov.json` -- whose tests build a throwaway tree and
     a coverage file, so the rule is held by the suite rather than by a number a
     later round would have to re-take by hand.  On this tree it answers `0`.
143. **The paths around them (round 191).**  The same round took thirteen more
     paths no run had taken, each of them a place where an answer is a *policy*
     rather than a computation: `pci_report.architecture()` answers the
     processor's own name for anything that is not x86/x64 (IDA's `mipsr` is not
     this tool's business to map), `_default_name()` falls back to
     `rtti_pci.<fmt>` for a database with no input file, and `vftable_to_dict()`
     builds a row without the utils of a run -- which is *why* round 166 could
     remove `_addr(ea, u)`: `hex()` writes the same number for both widths.  The
     chooser's `CH_MULTI` list form gets the same three callbacks, so
     `OnGetLine`/`OnGetEA`/`OnGetLineAttr`/`OnSelectLine` unwrap a list to its
     first row and answer exactly what the integer form answers (a multiple
     selection draws no different rows); `item_name()` falls back to `sub_%X`
     when the database has no name for the address; and
     `method_classifier.get_ref_funcs()` has an xref branch for data produced by
     an older version -- it drops a duplicate and a reference that lands in no
     function.  None of these is a doubt: they are the answers of a tool that
     has to work on a database it did not build.

144. **Twelve citations that pointed at nothing (round 192).**  A document that
     writes ``msvc_rtti.py:1153`` is more precise than one that writes "the flag
     helper", and that precision is what makes a stale one worse than none: a
     reader who goes there finds a blank line and stops trusting the rest.  The
     repository wrote **264** such citations -- over seventeen files, in the
     README, the four documents under ``docs/``, the package's comments and the
     tools -- and nothing had ever resolved one.  Twelve landed on a blank line,
     every one of them because the code had moved underneath: a deletion of five
     lines in `msvc_rtti.py` (round 191's dead method) took the comment that says
     ``may be this is a bug on IDA`` with it, and the table in §6 of
     `docs/inventory.md` still cited the line it used to be on.  Twelve were
     corrected, and the rule is now a test --
     `tests/test_docs.py::TestTheLinesTheDocsCite` -- with two halves: the file
     exists and the line exists in it and is not blank (mechanical, 264 checks),
     and the line *says* what the sentence describes, which is what
     `tools/sentences.py` holds for the 140 quoted sentences and
     `tools/sdk_check.py` for the 1335 citations into the SDK; the walk says so
     in its docstring rather than pretending to read prose.  Two limits are part
     of the rule: a citation of a file the repository does not have is skipped
     (``apidoc/ida_kernwin.py:236`` is the SDK's Python, not the model's), and
     the model under ``tests/mock_ida/`` is never resolved, because its modules
     are *called* ``idc.py`` and ``ida_kernwin.py`` -- resolving those against
     the mock reported 54 failures that were the wrong file.
145. **The literals that had no account, and the searches that found nothing
     (round 192).**  Two censuses of the same question -- what is hard-coded and
     what is missing -- and both are worth their negative result.  The package
     holds **111** integer literals that are not `0`, `1`, `2` or `-1`; §5 of
     `docs/inventory.md` accounted for the bounds and now also for the eight that
     had no row: the size of an RVA (`4`, the base-class array's stride and the
     COL `offset` fallback), the two low bits a `pmeta` pointer must not have
     (`3`), the sign extension of a 32-bit RVA (`0xffffffff`/`0x80000000`), the
     `MAX_WARNINGS` of the two reports (`5`, twice), the width of the tree dump's
     rule (`78`, three times), the PySide6 threshold (`920`, IDA 9.2), the
     dark-mode luminance (`128`) and Qt's `QRgb` byte order.  Three are facts of
     the format and stay literals on purpose, two are presentation, three are
     policies of a report -- and each row names the test that holds it, or says
     that no test reads it because freezing a cosmetic choice helps nobody.
     The other census asked what is *missing*: there is no `except:` and no
     `except BaseException` in the package or the tools, no `TODO`/`FIXME`/
     `HACK`/`XXX`, no `# noqa`, no `# type: ignore`, no placeholder and no stub
     -- one `NotImplementedError` (`RTTIStruc.get_members()`, the base the
     subclasses fill in) which round 191 gave a test.  The strings that appear in
     many places are the report's field names, one vocabulary held by the schema
     tests, and §9.5 of `docs/inventory.md` is the walk that reads them.

146. **The twenty-two names that were this repository (round 192).**  The
     citation checker has to tell a citation of an SDK header or of the Python
     layer from a citation of *this* repository.  It did that with
     ``LOCAL_FILES``, twenty-two hand-written names of the package's modules --
     and the round that wrote ``test_utils.py:447-453`` and
     ``test_qtutils.py:124`` into §5 of `docs/inventory.md` was told "no such
     file in the SDK", because the vocabulary of SDK names is built from the
     headers and anything else with a line number was assumed to be one.  The
     folders are the list now (`pyclassinformer/`, `tools/`, `tests/`,
     `pyclassinformer_plugin.py`), so a test file, a tool and a module added
     tomorrow are covered the day they appear -- and ``tests/mock_ida/`` is
     deliberately left out: its modules are *called* ``idc.py``,
     ``ida_kernwin.py``, ``idautils.py``, and ``apidoc/ida_kernwin.py:236`` is a
     citation of the SDK's Python that has to stay in the SDK's half of the
     question.  Three tests hold it on a throwaway tree and on this repository,
     and the checker's numbers moved from 1335 to **1340** citations resolved --
     the three the round added, with 267 of them pointing into code rather than
     naming an exported symbol.

147. **A test that held an identity across a reload (round 192).**  Round 188
     wrote the rule down and round 190 found a fifth test that passed only in
     the order it was written in; this round's five new tests changed the draw
     again, and **seed 9** failed on a sixth.
     `test_facts.TestPlural.test_the_annotation_module_uses_it` holds that
     ``pci_annotate._plural`` *is* ``msvc_rtti.plural`` -- an identity, and the
     whole point of the test: a surface that kept its own copy would be a
     different object.  But ``require()`` *reloads* what it is given
     (py_idaapi.py:60), and the modules load each other through it, so a test
     that reloaded the parser leaves the annotation surface holding the previous
     function object; ``harness.reset_modules()`` imports rather than reloads,
     so it does not repair that.  Seeds 1-8 passed and seed 9, which drew a
     reloading test before this one, failed.  The test now reloads the surface
     the way IDA's own load does before comparing -- and says why, because the
     next reader of a one-line assertion deserves the two paragraphs of history
     that make it non-obvious.

     One thing is *not* settled, and it is written down here rather than left in
     a CI log: the workflow's second step ("no unclosed file", the same suite
     with ``-W error::ResourceWarning``) failed once on this round's commit and
     passed on a rerun of the same commit, on the same Python (3.12) -- so it is
     intermittent, not a regression.  Locally (3.11) the step is green three
     times over, including under an aggressive garbage collector
     (`gc.set_threshold(1, 1, 1)`), and a syntax-tree walk of every ``.py`` in
     the repository finds no unguarded ``open()``: the two the walk does find are
     `open(...).close()` one-liners in the tests of this tool.  What would settle
     it is the traceback of a failing run -- the sandbox cannot read the workflow
     logs -- or a Python 3.12 to reproduce on.  Until then the honest state is
     "a timing-dependent ResourceWarning that one run of 3.12 saw", not "no
     unclosed file anywhere".

     Settled, round 245, and not in the direction this item assumed: the step
     never failed.  The job history is readable where the logs are not
     (`gh api repos/forfun5134/PyClassInformer/actions/runs/<id>/jobs`): of 188
     runs of `tests.yml`, three were red -- two at *the suite in another order*
     (`--shuffle`, twice on the commit of 2026-12-11) and one at *the suite*
     (2026-12-10) -- and "no unclosed file" is not among the failed steps.  The
     intermittent warning this item recorded is, on that record, a
     mis-attribution of one of those two steps.

     It is also indistinguishable from a clean run, which is the part that
     matters: `-W error::ResourceWarning` turns a warning into an exception
     where it is raised, and this warning is raised in a `__del__`, so it is
     printed by `sys.unraisablehook` and the exit code stays 0 (item 117).  A
     check that cannot be red is not a check, and this one had been counted as
     a gate since round 181.  The gate is now inside the runner: the suite's own
     exit code changes when a run leaked a handle, the report names the count
     and every file, and a handle a *library* leaks is caught as well as one an
     `open()` in this tree leaves behind.  Five tests in
     `tests/test_hygiene.TestTheSourceItself` hold it, one of them the exit code
     of the old command on a leaking line.

     The two red runs are closed, round 247, one of them exactly as its step
     names it and the other one step over.  Both are readable by step and by
     commit where the logs are not (`gh api .../actions/runs/<id>/jobs`), and
     both were reproduced in a clone at their own commit:

     * **run 48800429336** (pull request, ``bfecdcf`` "Round 210", 2026-12-11)
       failed one step, *the suite in another order*.  At that commit
       ``python3 tests/run_tests.py`` is **1947 tests, OK** and
       ``python3 tests/run_tests.py --shuffle`` is **1947 tests, FAILED
       (failures=1)**: ``test_port_file_checks`` compares
       ``pci_port.is_a_version is pci_config.is_a_version``, and a test earlier
       in the shuffled order had called ``require()`` on the module that reads
       the port files, so the alias still named the *previous* function object.
       Two function objects, one rule -- this item's own shape, a second time.
       Round 210 fixed it in the test (the source the two names share, and the
       answer each of them gives, both survive a reload) and not in the alias.
     * **run 48636496349** (push, ``f459919`` "Round 195", 2026-12-10) failed at
       *the suite*.  At that commit the file order here is **1845 tests, OK**
       four times over, ``PYTHONHASHSEED=0`` included; the shuffled order is
       where it is red, and the round's own last commit says so -- *seed 11*
       failed.  Reproduced: ``--shuffle --seed 11`` fails
       ``test_row_9_92_says_it_when_one_of_the_two_forms_raises``, which read
       *2 row(s)* where it had put one, because row 9.37's test left its
       ``Functions`` chooser in the model's ``CHOSERS`` and
       ``get_chooser_obj()`` answers the first window whose title matches
       (kernwin.hpp:7438).  ``4ab147d`` parks the registry for the length of
       the probe tests (``the_functions_window()``) and the same order is green
       on the merged tip.

     One word of the second run is not settled: the step the runners saw was
     *the suite*, and the step this sandbox reproduces is the shuffled one.  The
     job's log is unreachable (the download redirects to a blob store this
     sandbox cannot reach) and CI is Python 3.12 where this sandbox is 3.11.2,
     so the file order cannot be run on the version that ran it.  The commit was
     red, the leak the round then fixed is in it, and which step carried the red
     is recorded as unattributed rather than guessed.

     One thing came out of it that is not a paragraph: a shuffled run that fails
     now names its seed **at the end** of the output (``say_the_order()`` in
     ``tests/run_tests.py``), where a CI log is read, and not only before the
     dots.  Seed 11 is the whole of what reproduces the round-195 red, and it
     took a clone, two checkouts and this note to find it.

     One more thing from round 193, recorded the same way because it is the same
     kind of fact: one run of ``--shuffle --seed 9`` reported one failure, and
     the output was filtered to the last line, so which test it was is not known.
     What is known is that it is not the order: the loader's list is byte for
     byte the same in every process (1836 tests, the same first name, the same
     digest over all of them), so seed 9 draws one order and only one; that
     order then passed nine times, a fourth hash seed does not change it (four
     runs, ``PYTHONHASHSEED`` 0 to 3), and the suite has no ``subprocess``, no
     thread and no clock in it.  The one difference of that run is that a second
     copy of the suite was still finishing in the same sandbox, and the failure
     has not been seen since.  "An unknown, one occurrence, under load" is the
     honest state; a rerun that passes is not evidence that it is fixed.

148. **The two shapes a chooser's callbacks are handed (round 193).**  Four
     ``isinstance(n, list)`` unwraps -- three in the row callbacks of the result
     list and one in the tree -- said that a row can arrive as a list.  The
     wrapper says otherwise, in one place: it has two chooser classes and only
     ``py_chooser_multi_t`` turns the selection into a list
     (``PyW_SizeVecToPyList(*sel)``, py_kernwin_choose.hpp:752-753) for the six
     callbacks that take a selection -- `OnInsertLine`, `OnDeleteLine`,
     `OnEditLine`, `OnSelectLine`, `OnRefresh`, `OnSelectionChange` (:817-856).
     The row callbacks live in the mixin both classes share, and each is called
     with an integer: ``get_row()`` and ``get_ea()`` take ``size_t n`` (:55-70),
     the colour is asked for with ``"i", int(n)`` (:484-485), the address with
     ``PY_BV_SZ`` (:534).  So none of the four could run against IDA -- the
     tests reached the list's three only by handing them a list the wrapper never
     makes -- and they are gone; the one that stays is `OnSelectLine`'s, because a
     multiple selection does arrive as a list and an older wrapper sent the row
     itself.

     The mock had the same mistake from the other side: `Refresh()` handed the
     integer ``-1`` to every chooser, and a ``CH_MULTI`` one is refreshed through
     ``refresh(sizevec_t *)``, whose callback gets the list (:847-850).  It now
     passes the shape the wrapper passes, and `tests/test_ui.py` holds both
     shapes.  Nothing a user sees changed -- what was removed is a branch, not an
     answer -- but a test that asserts a shape IDA never sends keeps the mock
     honest only until someone reads the wrapper, which is why the reading is
     written down here.

149. **Three helpers that were written twice (round 194).**  A census of names
     defined in more than one module found five identical bodies; two were
     trivia (`OnGetEA` answers the same thing in both choosers, `update()` is
     `AST_ENABLE_ALWAYS`, `_count()` is one line) and three were the same
     function twice -- and each time the duplication had let a sentence that
     says "once" or "one place" become false.

     * `chcol()` -- `CHCOL_PLAIN` is a `#define` of the header (kernwin.hpp:3287)
       and the Python layer *copies* the constants onto `Choose`
       (py_kernwin_choose.py:79), so a lookup that tries both spellings is the
       version-independent way to write a column flag.  The tree had one, and the
       list had a copy whose docstring said "see mc_tree.chcol".  It is
       `ida_compat.chcol()` now, and both modules name it.
     * `jump_to_and_say()` -- `jumpto()` answers "success" (kernwin.hpp:5335) and
       the refusal was said once *per module*: the tree and the list each kept a
       record, so one database could print the same sentence twice, which is what
       `docs/real-ida-checks.md` row 9.56 promised it would not ("once, however
       often the row is clicked").  One record for the plugin now, and a test
       clicks a refused row in both windows to hold it.
     * `is_a_version()` -- no SDK involved: the rule that `True` is not a version
       number (round 180) was written in the options file and again in the port
       file, while `tests/test_port_file_checks.py` said it was "the one place
       that rule is written".  One definition in `pci_config`, named by `pci_port`,
       and the test that says so now checks the identity.

     The general lesson is the shape of the mistake and not the three functions:
     a duplicate is survivable while nobody reads it as a promise, and the
     promises here were in a test docstring, a document row and a comment on the
     very line.  What finds the next one is a walk, so the census is written down
     in §11 of [`docs/inventory.md`](/docs/inventory.md) with the command that
     reproduces it -- four of the five are still there because they cost nothing,
     and this item is the answer for them.

150. **The numbers with a name and no sentence (round 195).**  Round 195 walked
     the source for everything a reader could call unfinished and found that the
     *hard-coded* part of the inventory had a hole with a clean edge: the
     `literals` walk of [`tools/inventory_check.py`](/tools/inventory_check.py)
     reads integer **default arguments**, so a module-level `NAME = 1000` was
     outside every gate -- it is not a default, not a dead body and not an
     unread name.  The walk now reads every module-level integer of the package
     and the plugin that is not an attribute bit of MSVC's `rtti.h` and not a
     colour packing, and five of them had no sentence in `docs/inventory.md`:
     `MAX_ROLES` (3), `EXPORT_VERSION` (1), `ENTRY_COUNT` (7),
     `WATCH_INTERVAL_MS` (1000) and `WATCH_LOOKS` (10).  Each is a §5 row now, with the test that holds it,
     and `TestTheNamedNumbers` in [`tests/test_hygiene.py`](/tests/test_hygiene.py)
     is the rule: every module-level integer constant of `pyclassinformer/` and
     `pyclassinformer_plugin.py` is named in the inventory.  The two exemptions
     have their own §5 row -- the `CHD_*`/`BCD_*` bits are *read* from MSVC's
     header (`RTTIClassHierarchyDescriptor::attribute`,
     `RTTIBaseClassDescriptor::attributes`) and the colours are `0xAARRGGBB`
     packings -- and `MEMBER_*` is deliberately not exempt: those four are the
     kinds of member this code knows how to describe.

     Three things the same walk settled:

     * the timer's two numbers.  `register_timer()` documents the interval in
       milliseconds and a callback that "can return -1 to unregister the timer;
       any other value >= 0 defines the new interval" (kernwin.hpp:5583-5584),
       so the registration and every look after it have to answer the same
       number: `test_ui.py` `test_the_watch_asks_to_be_woken_once_a_second`
       compares `WATCH_INTERVAL_MS` with both -- the interval the timer was
       registered with and what one look answers back.
     * `apply_member_types()` returned `True` whatever the save said.  Its last
       line was `_save_tinfo(tif, info.name); return True`, so a type IDA
       refused to keep read like a kept one.  `set_named_type()` answers a
       `tinfo_code_t` (`typeinf.hpp:4073`) and `_save_tinfo()` already turns
       that into a bool, so the function now returns it; every caller ignores
       the answer on purpose (the step is cosmetic), and
       `test_a_save_that_is_refused_is_what_the_answer_says` makes the save
       refuse so that "on purpose" is a test and not a habit.
     * the tree's separator.  `dirtree_utils.ensure_dir()` splits a path on `/`
       only, which is right on every platform and not a Unix assumption:
       `dirtree.hpp` is a namespace of its own, the folded separator
       `DIRTREE_FOLDED_SEP` "is not split by the path parser" and "nullptr or
       \"/\" means root" (dirtree.hpp:532-535).  A backslash is a character
       there, and `mc_tree.sanitize_name()` folds it before a name reaches the
       tree; `test_utils.py` `test_a_backslash_is_a_character_and_not_a_separator`
       holds both halves.

     The round's seven tests changed the seed the shuffler draws, and seed 11
     failed: `test_ida_probes` row 9.92 read two rows where it had put one.  The
     cause was a test leak, not the probe: row 9.37 appended a `Functions`
     chooser to the model's `CHOSERS` and never took it out, and
     `get_chooser_obj()` answers the *first* window whose title matches
     (kernwin.hpp:7438) -- so whichever test drew second inherited the first
     one's window.  Every test that needs a window now parks the registry for
     its block and puts the list back in place (`the_functions_window()`, one
     helper instead of four copies of an append).  Seeds 1, 3, 7, 9, 11, 42 and
     195 are green.  Whether this is also the seed-9 failure of item 147 is not
     knowable from here -- that order cannot be drawn again on a suite that has
     changed twice since -- but it is the shape that record describes: one test
     leaving global state that the next one reads.

     The census also re-read the duplicates of round 194 and the options: the
     three `FORMAT_VERSION` names are still three versions of three files (not
     re-opened), the two `MAX_WARNINGS` are one §5 row with two sites, the two
     `_REGISTER_FAILED` sets are per-module records whose own comments name each
     other, and `config.rtti` -- the only option with a single consumer -- is
     the master switch that decides whether `rtti_parser.show()` runs
     (`pyclassinformer.py:114`), not an option nobody reads.

151. **The bounds a comparison holds, and a default that said the opposite
     (round 196).**  Round 196 asked the same question a third time -- what is
     unknown, doubtful, hard-coded or unimplemented -- and the answer was two
     classes of line that no walk asked about.

     The first is a number a **comparison** holds something to.  Round 192 read
     the integer literals written inside a function and round 195 gated the
     module-level ones (`TestTheNamedNumbers`), but `len(signature) > 3`,
     `msize == 4`, `off_size == 8`, `seg0.bitness == 2` and seven more were in
     neither: not a default argument, not a module constant.  The `literals`
     walk of [`tools/inventory_check.py`](/tools/inventory_check.py) reads
     them now -- keyed by the comparison's own text, so the key does not move
     when a line does -- and §9.4 of
     [`docs/inventory.md`](/docs/inventory.md) carries a sentence for each.
     None of the eleven was wrong, and that is the point worth writing down:
     the widths and the bitness come *from* the headers (`is_64bit()` is
     literally `return bitness_ == 2`, segment.hpp:232, and the numbering is
     0=16bit, 1=32bit, 2=64bit in the three predicates, segment.hpp:228-232), two are the shortest name a
     mangled string or a signature can still say anything with, and one pads a
     Qt version to its two numbers.  A class no walk asks about is a class
     nothing guards, and the guard is cheap once the question is asked.

     The second is a default that disagreed with the option it defaulted for.
     `run_pci()` reads the options with nine `getattr(config, "name", <default>)`
     calls, and the `annotate` one defaulted to `False` while
     `pci_config.annotate` is `True`: a caller handing the function a plain
     object lost the comments and the run said nothing about it.  The fallback
     is `True` now, and `TestTheOptionFallbacks` in
     [`tests/test_hygiene.py`](/tests/test_hygiene.py) reads every one of the
     nine out of the syntax tree and compares it with the `pci_config` class --
     the one place the default is written, which the constructor, the dialog and
     the saved options all read.  The tenth read of an option,
     `pci_config.save()`, takes the name from the loop over `OPTIONS`, so it is
     not a literal: `tests/test_utils.TestOptions` already holds that tuple to
     the constructor and the form.

     The rest of the third pass found nothing to change, and the negative
     results are the check: the module constants are the round-195 gate's (all
     seventeen named, the `CHD_*`/`BCD_*` bits and the colours exempt with a §5
     row each), the eight integer default arguments are the `literals` walk's,
     the eight duplicated bodies of round 194 are still there on purpose, the
     `FORMAT_VERSION` name stays three versions of three files (not re-opened),
     the two `MAX_WARNINGS` are one §5 row with two sites, the two
     `_REGISTER_FAILED` sets are per-module records whose comments name each
     other, and `config.rtti` -- the only option with a single consumer -- is
     the master switch of `pyclassinformer.py:114`.  What is left is what
     cannot be settled offline and is written down as such: the seven rows of §6
     that need a live IDA (9.37, 9.39, 9.68 and 9.89-9.92), the six
     `ImportError` shims that only run on a Python old enough to need them, the
     handlers that stay silent because the UI may already be gone, and the one
     intermittent `ResourceWarning` of item 147.

     The numbers: 1845 tests became 1850, the walks went from 113 findings to
     **124** (the eleven comparisons, all accounted), the inventory's §9 block
     and item 102's table were rewritten by
     `python3 tools/inventory_check.py counts --update`, and one statement of
     `pyclassinformer.py` changed (`False` to `True`).

152. **The table nobody compared, and a number in prose (round 197).**  Round
     197 asked the question a fourth time, and the first answer was a table that
     had already gone stale.  §10 of
     [`docs/inventory.md`](/docs/inventory.md) is the half of coverage that
     statement counting cannot see -- the condition that only ever went one way
     -- and it was measured by hand in round 193: fourteen rows, a total of 145,
     and the sentence "145 is what that prints for this tree".  By round 196 the
     tree printed 142, and three of the rows were wrong in both columns
     (`ida_compat.py` 22 where the run said 23, `mc_tree.py` and `pci_chooser.py`
     3 each where it said 1); nothing compared the table, so nothing said so.
     The numbers move when the code does, which is exactly why §7 has a column
     for them and why §10 does not get to be hand-written.

     It is a command now.  `python3 tools/inventory_check.py branches --coverage
     /tmp/cov.json` compares the table in §10 with a `coverage json` run and
     `--update` writes it, the same pair `counts` has had since round 166, with
     the markers that make "this block is a script's" visible in the document.
     The table has one row per module of the package (a module the tool does not
     know about is a module with no row, which
     `tests/test_inventory_check.TestThisRepository` refuses) and three columns:
     the lines no run executes, the branches half-taken, and -- the column the
     section is really about -- the arcs that *land* on a line no run executes,
     which is a body nothing has entered rather than a condition that went one
     way.  This tree's run is **99 / 142 / 83**.  The 83 were then read one by
     one: every one is an `return ` early (`get_vtbl_methods` on a slot IDA has
     not made code, `get_strlit` on a string that is not there), a `counters =
     {}` after the report path raised, a `pass` after a damaged structure, the
     `__main__` guard, or the `ImportError` shim -- the two kinds §10 already
     argues, with no third kind in the list.

     The second answer was a number written in prose.  `pci_port.py` and
     `pci_report.py` both describe the walk's stop as "the 8192-slot limit", and
     8192 is the default of `pci_utils.get_vtbl_methods(max_entries=8192)`: a
     limit the code owns, spelled out in two documents, compared by nothing.  A
     round that changed the default would leave both sentences describing a walk
     this code no longer has.  `TestTheNumberInTheSentence` in
     [`tests/test_hygiene.py`](/tests/test_hygiene.py) reads the default out of
     the syntax tree and every "the N-slot limit" out of the prose, and a
     `4096` in either sentence fails it (checked by changing the default to
     4096 and watching it fail).  The other 8192s were looked at and left alone:
     `get_strlit` and `get_strlen` cap *a string*, `get_vtbl_methods` caps *the
     slots of a vtable*, and merging the three into one name would say the two
     are one limit, which they are not.

     The rest of the fourth pass found nothing to change: the seven rows of §6
     still need a live IDA (9.37, 9.39, 9.68, 9.89-9.92), the six `ImportError`
     shims still run only on a Python old enough to need them, the handlers that
     stay silent still do because the UI may already be gone, and item 147's
     intermittent `ResourceWarning` is still a record and not a fix.

     The numbers: 1850 tests became 1861 (eight for the branch table, one that
     the document's rows are the package's modules, two for the sentence's
     number), one command (`branches`) and one test class are new, no statement
     of the package changed, and §10's table is now written by the tool that
     compares it.

153. **The counts the prose spells, and three that were wrong (round 198).**
     Round 198 asked the same question a fifth time, and the answer was the
     class round 197 had opened and left half-done: a number in a sentence.  §10
     was one; this round is the rest, and three of them were **wrong**, not just
     ungated.

     The first is a count that disagrees with its own list.  Items 151 and 152
     each said six rows and then listed seven (9.37, 9.39, 9.68 and a range of
     9.89-9.92) -- three plus four -- where §6 has had seven since round 189
     added row 9.92.  The second is the same shape one item earlier: item 136
     counted the probe script's probes twice in one sentence, six and then seven,
     for a script that has had one probe per row §6 names since that round.  The
     third said what the tree *is*: item 103's present tense claimed 108
     findings, 108 answered, 0 unaccounted, 0 stale, sixteen findings after the
     walks had stopped answering 108 -- and a present-tense count is the one
     shape a document may not carry, because `counts` is what says it.

     All three are rewritten, and the rule behind them is a test.
     `tests/test_docs.TestTheCountsWrittenInWords` reads counts **spelled in
     words** as well as written in digits: §4's "**fifty-two**" against the reach
     walk, its six-part breakdown ("twenty chooser callbacks, three dirtree
     callbacks, four `activate()` handlers, `updated_actions()` and
     `ready_to_run()`, seven by protocol, sixteen seams") against the categories
     §9.6's answers fall into, item 103's table of the same six numbers, item
     66's "**Sixteen** features" and its numbered rows, the README's copies of
     16 and of the checklist's 140 rows and of §6's seven doubts, §11's "it
     prints three names" and the files each of the three is in, and
     `docs/real-ida-checks.md`'s six against the seven §6 names -- the difference
     being the row whose title says IDAPython, which is a question about the API
     and not a doubt about this code.  Each was checked by breaking it: a
     `fifty-three`, a `Seventeen`, a `19` in item 103's table, a `six` in the §6
     sentence -- every one fails, and the message names the sentence.

     The tool lost a copy too: `tools/inventory_check.py`'s comment over the
     reach reasons said "the fifty-two unreached definitions", a third copy of a
     number §4 already states.  §11 of the inventory says the same sentence as a
     rule: a number a document can compute is a number the document should
     compute.

     Two lines of `tests/` went with it, found by running the linter over the
     whole repository rather than over the package alone: `harness.reset()` made
     the same import twice in one function (the first one read by nothing), and a
     test dropped the parser's answer into a name nothing read.  Neither changed
     an answer; both are the kind of line a linter would have named for any round
     that ran it, which is why the round that ran it names them.

     The numbers: 1861 tests became 1873, all twelve in `tests/test_docs.py`; no
     statement of the package changed, so the coverage is the run of round 197
     (5803 / 99, 2328 / 142, 97%) and the walks, the citations and the counts are
     where that round left them.

154. **The table's own numbers, and the citations into this tree (round 199).**
     Round 199 asked the question a sixth time and found the last place where a
     number is written twice with nothing comparing the two: §5 of the
     inventory.  Round 195 gave every module constant a sentence and
     `TestTheNamedNumbers` holds each name to the document -- but it asks
     whether the *name* is there, not whether the **value** in the table is the
     value in the code.  §5's first column is a hand copy of seventeen numbers:
     ``240`` for `MAX_FOLDER_NAME`, ``0x4000`` for `MAX_BASE_CLASSES`, ``3`` for
     `MAX_ROLES`, ``7`` for `ENTRY_COUNT`, ``1000``/``10`` for the watch,
     ``0``-``3`` for the four member kinds, and the three ``8192`` default
     arguments.  Any of them could have been edited with the suite green -- the
     constant's *own* test only says that the behaviour around it changed, never
     that the document still describes it.

     It is compared now, in
     `tests/test_hygiene.TestTheValuesOfSectionFive`.  The table is read cell by
     cell, the site cell is resolved three ways -- ``module.NAME``, a bare
     ``NAME`` beside the ``module.py:NNN`` that locates it, and
     ``module.function(argument=N)``, whose module is the first name of the path
     and whose function is the last name before the bracket -- and the values
     are compared as sets: fourteen rows, which includes the range
     (``0``-``3`` against the four `MEMBER_*` constants) and the two numbers of
     one row (``1000``, ``10`` against the two timer constants).  Seven rows are
     skipped on purpose and say why in the test: their numbers are literals
     inside a function (the stride's ``4``, the ``78``-column rule, the
     ``0xffffff`` packing, ``920``, ``to_signed32()`'s pair), not a name with a
     value.  Both directions were checked by breaking them: a ``241`` in the
     table fails against the code's 240, and `MAX_ROLES = 4` in the code fails
     against the table's 3.

     The same class reads the *citation* in each row -- ``mc_tree.MAX_FOLDER_NAME
     (`:84`)`` -- and holds that line 84 of that file contains the name, which
     is true for all eight rows that cite a line, and would not survive a round
     that inserted code above one.  And the rest of the citations into this tree
     -- 296 of them across the four documents, of which 157 are in this file --
     had no check at all: the header citations have had `sdk_check citations`
     since round 66 (no such file, a line past the end, a blank line), and
     ``module.py:NNN`` had nothing, in a repository whose rounds delete lines
     (round 194 deleted thirteen).  `tests/test_docs.TestThePythonCitations`
     holds every one of them inside its file, and says how many it read so that
     a walk that stopped seeing them fails instead of passing.

     The round also ran the suite's own rule against itself, which is worth
     writing down: the first version of the value reader used
     ``ast.literal_eval`` inside a ``try``/``except``, and
     `tests/test_silent_handlers.py` refused it -- a handler in a test file that
     was not on the list of the suite's silent handlers.  It is a lookup of a
     literal's two shapes now, and the rule that caught it is the one that says
     a handler has to be a decision.

     The numbers: 1873 tests became 1880, seven of them new and all in the two
     files above; no statement of the package changed.

155. **The two samples the README shows, and a line count (round 200).**  Round
     200 asked the question a seventh time and found the one place where a
     *whole document* is a copy of what the code writes: the two JSON samples in
     the README.  The report sample is a reader's first look at the format --
     thirteen keys at the top, thirty in a vftable -- and the port-file sample is
     the same for the other document, row and method included.  Nothing compared
     either with the writers.  The smallest form of the defect was in the report
     sample: its ``generated`` read ``2026-11-08T10:30:00``, and the export's
     format string is ``%Y-%m-%dT%H:%M:%SZ`` -- a document showing a timestamp
     shape this code never writes.

     `tests/test_port.TestTheSampleInTheReadme` holds both samples to the
     writers: the report's top-level and per-vftable key sets against
     ``build_json()``, its ``tool``, ``format_version`` and ``plugin_version``
     against the modules, its timestamp parsed *with the writer's own format
     string* (read out of the source); and the port file's top, row and method
     key sets against ``pci_port.collect()``, with ``format``, ``format_version``
     and ``plugin_version`` against the constants.  Both were checked by
     breaking the document: a sample without ``Z`` fails as
     ``time data '2026-11-08T10:30:00' does not match format
     '%Y-%m-%dT%H:%M:%SZ'``, and a vftable without ``walk_stopped_at`` fails as a
     list of keys.  Both samples were otherwise in agreement -- 8 / 13 / 12 keys
     -- which is the negative result worth writing down: the format has not
     drifted, only the timestamp it was shown with.  The row's twelfth key is
     `end_check_failed_at` (round 272, which gave the saved file the reason the
     conversion already carried), and the sample and the method are written the
     same day: a key added to `vftable_record()` and not to the README fails the
     same test.

     The second answer is a sentence about how much a user has to paste.  Row
     9.77 of ``docs/real-ida-checks.md`` says the load prints "four to eight
     lines", and nothing measured it: a round that adds one message to the load
     leaves the instruction describing a paste that cannot happen.
     `tests/test_docs.TestTheLoadsOwnLines` reads the band out of the row and
     counts the lines a load prints in the model -- seven -- so the band and the
     code cannot part company silently.  The model's session is not a real IDA's
     (one of the seven says the menu cannot be read without Qt), but a message is
     a line either way, which is what the band is about.

     The numbers: 1880 tests became 1886, six of them new (four in
     `tests/test_port.py`, two in `tests/test_docs.py`), and item 66's row for
     `tests/test_port.py` moved from 279 to 283 because that test counts its own
     module.  No statement of the package changed.

156. **The counts in the tools' own docstrings, and one menu label (round 201).**
     Round 200's answer was that a document which copies the code drifts; round
     201 found the copy that nothing reads at all: the docstrings of the tools.
     `tools/inventory_check.py` opened with "The four walks ..." and runs six;
     §9 of `docs/inventory.md` was headed "The four walks, as a table" over six
     subsections, and the sentence under its block called the coverage commands
     "the two walks this file is made of"; `tools/ida_probe.py` said §6 "names
     the six of them" for the seven rows it probes.  Every one of those numbers
     is the number of something the code counts, so a test can hold it: the
     spelled number in the tool's first line, in §9's heading, in the README and
     in this document is compared with `len(inventory_check.KINDS)`, and the
     probe script's with the rows `tools/rows_check.py` finds
     (`tests/test_docs.TestTheCountsTheToolsState`, four tests).

     The second answer was a label.  Three tests in `test_qtutils` quoted
     `PyClassInformer: Export RTTI report as text.` -- one period where
     `pci_chooser.EXPORT_ACTIONS` writes an ellipsis -- and a reader comparing
     the menu with a test would have found a label the plugin never registers.
     The three export labels share a prefix, which is what makes the rule
     mechanical: every string constant in `tests/` that starts with it must be
     a registered label, the `{}` template with one of the three words filled
     in, or the label cut short with `...`; the test is
     `tests/test_ui.TestEveryExportLabelATestQuotes`.  Row 9.78 of
     `docs/real-ida-checks.md` now spells all three labels out where it used to
     write `... as CSV...` for two of them.

     The numbers: 1886 tests became 1891, five of them new (four in
     `tests/test_docs.py`, one in `tests/test_ui.py`).  No statement of the
     package changed -- the statements, the branches and the coverage are round
     200's run -- and no walk finding, row or citation moved.

157. **Two numbers the documents stated and nobody recounted (round 202).**
     The first is round 182's own: item 118 said `lib_classes.json` "ships 486
     exact class names" and deleted one of the 486 in the same paragraph, so
     the page was one ahead of the file from the moment the fix landed, and
     `docs/inventory.md` kept the same sentence in the present tense about a
     rule that is no longer there.  The file ships **485** exact names, one
     prefix and no regular expression; the two sentences now say so (the
     inventory's in the past tense, because its subject is the round), and a
     test reads the digits out of item 118 and compares them with the file's
     list: `test_the_rules_file_is_counted_right` in
     `tests/test_docs.TestTheCountsWrittenInWords`.

     The second is `pci_config.saved()`'s docstring, which said a run does not
     start "by re-ticking the same thirteen boxes" while `OPTIONS` holds
     fourteen.  Both halves were true -- the fourteenth is the other radio of
     the search area, which the sentence did not name -- and a reader counting
     the options found one more than the docstring with no way to tell which
     was wrong.  The sentence now names what it counts, and a test holds the
     word to `OPTIONS` less the radio:
     `tests/test_utils.TestOptions.test_the_docstring_of_saved_counts_the_checkboxes`.

     What the round found *missing* was a check rather than a defect: the
     README's options table states every option's default in its third column
     (`on` / `off`), and the one test that read the table took the names and
     counted the rows.  All fourteen defaults agree with `pci_config`'s class
     attributes today; nothing would have said so if one did not, and a default
     changed in the code would have left the table wrong in silence.
     `tests/test_utils.TestTheDefaultsTheDocumentationStates` reads the column
     and compares it with the class attribute, which
     `test_the_class_defaults_are_the_initializer_defaults` already holds to the
     constructor's.

     The fourth was a gate that had stopped looking.  Item 66's rule holds every
     ``module (N)`` in the feature table to the count of that module, and its
     pattern asked for a closing parenthesis right after the digits: the table's
     first row writes ``(11: the defaults, form vs options, ...)`` -- the count,
     a colon and the list of what it counts -- so that row's number had never
     been read, and it said 11 while `test_utils.TestOptions` had 15.  The group
     the pattern skips is optional now, the row says 15, and the same mutation
     that the rule was written for fails it again.

     The numbers: 1891 tests became 1894, three of them new (one in
     `tests/test_docs.py`, two in `tests/test_utils.py`).  No statement of the
     package changed -- the coverage is round 200's run -- and no walk finding,
     row or citation moved.

158. **The answers nobody read, as a check (round 203).** The documentation has
     stated the rule since round 98 -- an answer nothing reads is an answer
     that cannot be checked -- and nothing counted it.  A call of a function
     whose header documents what it returns, written as the whole of an
     expression statement, throws the answer away: what the plugin does when
     the answer is ``False`` is then a question with no answer in the code.

     The walk is `answers`, and it found the rule *mostly* kept: **31 dropped
     answers over 7 calls**.  Four are decisions the document already made --
     `add_func()` twice, where the effect is the answer (`get_func_start()`
     says whether the function is there, and both callers print a sentence when
     it is not), the toolbar pair (`create_toolbar()`/`attach_action_to_
     toolbar()`: "a colour, a toolbar: the plugin works without it", item 47),
     and the teardown's `unregister_action()`, `detach_action_from_menu()` and
     `unregister_timer()`, where the entry is gone either way and the plugin is
     on its way out.  The fifth is not an answer at all: `msg()` returns "number
     of bytes output" (kernwin.hpp:7757), which is what a channel returns, and
     the plugin writes text with it.

     The list is `UNREAD` in `tools/sdk_check.py`, one reason per key, and the
     check holds it in both directions -- a discard with no entry fails, and an
     entry whose call has started reading its answer fails too, so the list
     cannot outlive its reason.  A call of a function the header documents as
     returning ``void`` is not a discard of anything: `free_custom_icon()`,
     `reset_cache()` and the six `ida_compat` warppers of this rule are out of
     the walk by construction, and the calls to this repository's own modules
     are not answers of IDA's.

     The numbers: 1894 tests became 1901, seven of them new, all in
     `tests/test_sdk_check.py` (`TestTheAnswersNobodyReads`), on a stand-in
     header with a documented ``\\return success``, one with ``void`` and one
     returning a count.  The block below §1's table grew a line (13 summary
     lines became 14), the table grew its tenth row, and the README says ten
     checks.

159. **The same rule on the package's own answers (round 204).** Round 203 took
     the rule to IDA's documented returns; the other half of the calls -- the
     ones into `pci_report`, `ida_compat`, `pci_config` and the rest -- answer
     too, and nothing looked at them.  For those there is no header to quote:
     the walk asks the module's own source whether the function returns a value
     at all (a `return` with an expression, and not `return None`), which is the
     half of the documentation a person can check mechanically.

     It found **17 dropped answers over 9 functions**, and every one of them
     was already decided somewhere in the code or its docstrings -- what was
     missing was the list: `apply_struct()` (its three calls' answers are kept
     in `_UNTYPED`, and `run()` prints the one line), `apply_member_types()`
     (cosmetic by its own docstring, round 195), `ensure_dir()` (called once for
     its side effect, by the branch that does not fill the folder),
     `show_pci_chooser_t()` (the window keeps its own reference in `CURRENT`),
     `pci_config.save()` and `remember_export()` (both print their own warning),
     `pci_report.export()` (it prints "Report exported to ..." or why it could
     not) and `export_last()` (the two "Nothing to export" sentences are in it),
     and `run_pci()` (its return is the compatibility path for a script).

     The list is `UNREAD_LOCAL`, keyed by `module.function`, and the two halves
     share the same two-way rule: a discard with no entry fails, and an entry
     whose call starts reading its answer fails.  The alias is read from the
     file's own `import pyclassinformer.x as alias` line, indented or not --
     `method_classifier` imports two modules under `if tree_categorize:`, and a
     pattern anchored at the left margin missed them until this round.

     The numbers: 1901 tests became 1904, three of them new, all in
     `TestTheAnswersNobodyReads` (a package answer with no reason, one with a
     reason, and an import inside a block being read).  The block below §1 keeps
     its 14 lines -- the `answers` line changed, it did not grow -- and the row
     of the table now says both halves.

160. **The third shape of call: the methods (round 205).** Rounds 203 and 204 read
     the IDA calls and the calls into this package's modules; `self.method()` --
     a class calling one of its own methods -- was the last shape the walk did
     not look at, and it is where a failure has the shortest distance to hide:
     the caller is inside the class that documented the answer.

     The walk resolves the name against the class the call sits in, so
     `self.Refresh()` (`Choose`'s), `self.hook()` (another module's class) and a
     name the file does not define are none of its business.  What is left is
     **13 dropped answers over 2 methods**, and both were already decisions:
     `mc_tree_t.add_item()` reads both of its answers -- a folder the cursor
     cannot enter and an entry that cannot be linked each say one line per
     answer and per database (round 138) -- and `pci_plugin_t.make_the_menu()`
     records the first answer of the session in `_MENU_ANSWER` for the report
     and prints the line when the menu is refused.

     The list is `UNREAD_METHOD`, keyed `Class.method`, with the two-way rule the
     other two have.  With it the rule now covers every call the plugin can
     write: into IDA, into this package's modules, and into its own classes.

     The numbers: 1904 tests became 1907, three of them new, all in
     `TestTheAnswersNobodyReads` (a method with no reason, one with a reason,
     and a method this class does not define being ignored).  The `answers` line
     of the block below §1 changed; it did not grow.

161. **The classes the kernel calls into (round 206).** Ten rounds of checks
     asked what the plugin asks IDA for; `calls` is the whole of that direction.
     The other half of the interface is the one IDA calls *into*: twelve classes
     of the plugin derive from an IDA class, and a name there that the SDK's
     class does not have is not an import error -- it is a method nothing calls
     and a callback that never runs, silent in both directions.

     The members come from two places, because neither has them all.
     `api_contents.brief` spells a class's members out in full
     (`ida_kernwin.Choose.OnGetLine`, 65 members under `Choose`, 74 under
     `Form`, 41 under `UI_Hooks`), and that is the authority for what IDA can
     call.  But the classes it hands to Python as opaque types are not there at
     all: `ida_idaapi.plugmod_t` has no member in the list, and `plugin_t` has
     `run` and `term` and not `init`.  So the C++ class its header declares is
     read as well (`loader.hpp:599`), function-pointer members included -- the
     `plugmod_t *(idaapi *init)(void)` field is why `pci_plugin_t.init()` is an
     override and not an invention.

     What it found: **48 of the classes' 80 methods are the base's** and 32 are
     their own.  Twenty-eight of those are named somewhere in the package (a
     helper the class or another module calls), two are Python protocol methods
     (`__del__`, which the interpreter calls), and two are the chooser's
     `get_hierarychy()` and `get_hierarychy_order()`, kept for backwards
     compatibility since their own comment says so (`pci_chooser.py:325`) and
     called by nothing in this tree: the first two entries of `OWN`, with that
     reason.  Fifteen class attributes, five of them the fields the kernel reads
     (`flags`, `comment`, `wanted_name`, `wanted_hotkey`, `help`), which is why
     a misspelt `wanted_nam` is an own attribute the package never names and
     fails the check.

     Two things fail outright, and neither had a rule before: a name that
     differs from the base's only by case (`OnGetline` for `OnGetLine` -- IDA
     calls the name it knows, and the typo would work in every offline test),
     and a pure virtual left unimplemented.  The SDK's three C++ bases declare
     seven between them: `action_handler_t`'s `activate()` and `update()` (the
     four handlers implement both), `dirspec_t`'s `get_name()`, `get_inode()`,
     `get_attrs()` and `rename_inode()` (`my_dirspec_t` implements all four),
     and `plugmod_t`'s `run()`.

     What it does not prove is two things.  The arity: `Choose.OnGetLine(self,
     n)` is compared by name, not by the number of arguments a `Choose` callback
     takes -- that is the `signatures` check's question, and it does not ask it
     of these twelve classes yet.  And the silence: a callback the class leaves
     *out* is only a finding when the header makes it a pure virtual; `Choose`
     has 65 members and the plugin implements 14 of them, and nothing says which
     of the other 51 it ought to.  So this round closes the naming half and
     writes the shapes down here, rather than claiming them.

     The numbers: 1907 tests became 1920, thirteen of them new
     (`TestTheClassesTheKernelCallsInto`: an override, an own helper nothing
     calls, a helper another module names, the case-only name, a pure virtual
     left out, a protocol method, a reason and a stale one, a field the kernel
     reads and one with a typo, the alias, and a class that is not IDA's).  The
     block below §1 grew by a line -- 14 summary lines to 15 -- which round
     205's did not.

162. **The shapes of the calls the kernel makes (round 207).** Round 206 compared
     the twelve classes by *name*.  A name is half a callback: the other half is
     how many arguments IDA hands it, and a method that wants one more raises a
     ``TypeError`` inside IDA's own loop, where nothing of this repository can
     see it.

     The door was a gap in `signatures`: it read the top-level functions of
     ``pywraps/`` and not their classes, so `Choose` -- a plain Python class in
     `py_kernwin_choose.py:5` -- and `Form` -- the same in
     `py_kernwin_askform.py:109` -- were compared with nothing, and the model's
     own `Form` could be anything at all.  Round 207 reads the classes too:
     **28 callables compared became 45**, and 224 not resolvable became 207.

     What that found was the model being *laxer* than IDA.
     `Form.__init__` was ``*args, **kwargs`` where the SDK takes ``(form,
     controls)`` (`py_kernwin_askform.py:881`); `Form.EnableField` was the same
     where the SDK takes ``(ctrl, enable)`` (`:1251`); `Form.GetControlValue`
     took nothing at all where the SDK takes ``(ctrl)`` (`:1310`), and answered
     a hard ``0`` for every control, so no test could tell a ticked box from an
     unticked one.  `Form()` and `EnableField(ctrl)` were calls that passed
     here and raise in IDA; both are refused now, and `GetControlValue` answers
     the control's own value.  The fourth was a name: `SetControlValue`'s first
     parameter was called `control` where the SDK calls it `ctrl` (`:1334`) --
     a hint, not an error, since the plugin passes it by position.

     With the classes read, `overrides` can compare the shape of every callback,
     and it does, from three sources in this order: a **Python stub** (31 of the
     40), the **C++ declaration** (7 -- `dirspec_t`'s five through
     `dirtree.hpp:134-160`, `plugin_t.init` through `loader.hpp:632`, which is
     a function pointer, and `plugmod_t.run` through `idp.hpp:2402`), and the
     **SDK's own examples** (2 -- `UI_Hooks.ready_to_run` and
     `updated_actions`, which the SDK declares nowhere and writes in
     `examples/ui/uihooks/log_misc_events.py:135` and `:144`).  A name two
     sources give different shapes to is not compared at all: guessing which one
     IDA means is how a name check starts lying.  The other 8 of the 48 are the
     classes' own constructors, and their shape is this package's business, not
     the kernel's.

     The verdicts are the **opposite** of `signatures`', and that is the point.
     A model *function* that requires fewer arguments than the SDK's accepts a
     call IDA refuses, which is why `signatures` fails on it.  A *callback* is
     called by IDA: one that requires **more** than the declaration hands it is
     a `TypeError`, and so is one that takes **fewer** parameters than the
     declaration has, because the defaulted ones are still passed --
     `dirspec_t::get_name()`'s ``name_flags`` is exactly such a parameter, and
     `my_dirspec_t.get_name(self, inode, flags=0)` takes it.  Accepting an
     argument IDA never passes costs nothing.  Today **0 of the 40 differ**.

     What it does not prove: the *values*.  A callback is compared by how many
     arguments it is handed and not by what they are -- that is the docstring's
     and the tests' business, and §6 keeps the questions a live IDA has to
     answer.

     The numbers: 1920 tests became 1932, twelve of them new -- nine in
     `TestTheShapeOfACallback` (each source, both wrong directions, the
     harmless one, and a callback no source describes) and three in
     `TestTheFormText` (the constructor, `EnableField`, and the value a control
     now answers).  The block below §1 changed in two of its fifteen lines and
     did not grow.

163. **The last six handlers no run entered, and two of them were not real
     (round 208).**  §4's fourth bullet has carried a number since round 157:
     the `except` bodies of the package and of the plugin file whose first line
     no measured line of the suite reaches.  Rounds 157-169 took it from 81 to
     7, round 184 to 6, and there it stood for twenty-four rounds, with a
     sentence that explained the remainder instead of closing it: "the
     import-time shims that only run on a Python old enough to need them"
     (§8, "the lines the offline suite never runs").

     It is a sentence worth checking, and it was wrong.  Four of the six were
     the same three lines, in `method_classifier.py`, `pci_config.py`,
     `pci_utils.py` and `qtutils.py`:

         try:
             ModuleNotFoundError
         except NameError:
             ModuleNotFoundError = ImportError

     ``ModuleNotFoundError`` is **Python 3.6**, and this plugin's requirements
     are "IDA Pro 7.4 or later" and "Python 3.x (tested on Python 3.8, 3.10,
     3.11 and 3.12)" (`README.md`, "Requirements").  No Python that can run
     this plugin lacks the name, so the ``except`` branch is dead code -- and
     two of the four, `pci_utils.py` and `qtutils.py`, never read the name they
     defined in the first place: the shim was a name nobody asked for.  The
     four are deleted, the way round 169 deleted the handler around
     `data.decode("utf-8", "replace")` -- a `try` that guarded a call that
     cannot fail.  `tests/test_hygiene.py` gained a rule for it
     (`python_guesses()`), so the next shim is a red check and not a habit.

     The other two were real code and *reachable*: the entry point's fallbacks
     for an IDA 7.4, which has neither `PLUGIN_MULTI` nor `plugmod_t`
     (`loader.hpp:624`, `:632`) -- `g_flags = ida_idaapi.PLUGIN_DRAW`
     (`pyclassinformer_plugin.py:23`) and `g_obj = object` (`:29`), and the
     `g_plugmod_flag` both decide.  The model is a 9.5 and has both names, so
     the test takes them away from `ida_idaapi`, **reloads** the plugin file
     (a reload is what IDA's own `require()` does, round 89), asserts the two
     fallbacks and `g_plugmod_flag is False`, and reloads the file again with
     the names back.  A copy of the file loaded under another module name would
     have proved the same three assertions and left the run's coverage blind to
     them, which is how the first version of the test showed up as a suite whose
     coverage report had lost 488 statements.

     The count is **0** now: no `except` body of this repository is executed by
     nothing.  What §4 says about the handlers the model cannot make fail is
     unchanged and still true -- the `qtutils._menus` three that need a real
     Qt, the two `__init__` reads of the parser whose guarded calls cannot
     raise, and the teardown's two -- but those are entered by tests now, and
     the sentence that used to lead that list no longer has anything to name.

     The price was the line numbers.  Four files lost five lines each, so the
     24 citations that point into them below the removed block were moved down
     by five by a script, and the three bare ``(`:42`)`` forms of §5 of
     [`docs/inventory.md`](/docs/inventory.md) -- where the number belongs to the
     row's module and the row also cites a *test* file whose lines did not move
     -- by hand.  `test_docs` holds every citation to a line that names
     something and `test_hygiene` holds §5 to the line it quotes, so the shift
     is checked and not trusted.

     The numbers: 1932 tests became 1935 (the 7.4 test and the rule with its
     own self-check), the statements 5803 became 5787 and the missed 99 became
     87, the branches are 2328 with 141 partial (142 before), and the count of
     handlers no run enters is 0 of 0 silent.  Nothing in `tools/` changed: this
     round is code deleted, one test added in two places, and the documents
     that quoted the six.

164. **The four lists, and where each of them is answered (round 209).**  A
     question this document asks over and over is "what is not known yet"; the
     answer is not one list but four, and they live in four places.  Round 209
     walked all four again and wrote them down together, because a list nobody
     reads as a list is a list that silently grows.

     | The list | Where it is | How many | What a row means |
     | --- | --- | --- | --- |
     | **not implemented** | §1 of [`docs/inventory.md`](/docs/inventory.md) | **8** | a callback or an event IDA offers that the plugin answers "nothing" to, with the SDK's sentence for why nothing is right -- and, in two rows that are not IDA's, the chooser's `OnInit()` and the package's one `raise NotImplementedError` |
     | **hard-coded** | §5 of the same file | **25** | a number the code owns, with what it bounds and what happens at the bound; three of the 24 were added this round |
     | **doubtful** | §6 of the same file | **9** | a defensible answer no offline test can prove; **8** of them are open and each has a probe in `tools/ida_probe.py` |
     | **unknown** | §1 of *this* document | **174** | a name the SDK does not answer for: **78** callables `signatures` cannot resolve (**3** the SDK exports by name with no signature anywhere, **36** the model's own -- **35** by one of three rules and **1** named -- **36** protocol methods, **3** a name that belongs elsewhere), **90** surface names the model has and the SDK does not, **6** constants no header writes -- 305 before round 216, when the C++ the binding is generated from became a route (§171); 229 before round 217, when a method's declaration was found in the body of its class (§172); 178 before round 218, which learned to read a typed cast (§173); 176 until round 223, which gave each of the 78 a rule and removed two names the model had invented on SDK types (§178). Round 248 asked a fourth source, the SDK's own list of the Python API (`plugins/idapython/api_contents.brief`), and it names **37** of the 174: **22** on the class the model has it in, **9** on the public base a private class of the model implements, **1** on another class of the module, **4** on the `qvector` instantiation a class of the SDK derives from (round 249: `kernwin.hpp:3398`, `typeinf.hpp:5598`, `typeinf.i:378`), and **1** the SDK's own code iterates (`swig/typeinf.i:477`). Their signatures are still not compared -- that is what leaves them in this list -- and each row now says which of the four it is |

     Three of those four are counted by a test now
     (`tests/test_docs.TestTheFourLists`): the rows of §1, §5 and §6 are read out
     of the inventory and compared with the numbers above, and the eighth probe
     with them, so a round that adds a number or a doubt has to say so here.
     The fourth list is the one the SDK comparison prints -- `signatures`,
     `surface` and `constants` -- and it is gated where it is printed: §1's
     three rows quote those numbers and `counts` compares the rows with the
     tool.

     What round 209 found in the walk was that two of §6's rows described code
     that was not there: the chooser argument was said to be the object
     `get_chooser_obj()` answered (the code passes the caption `"Functions"`,
     which is what `kernwin.hpp:7462` and `:7438` take, and it calls
     `get_chooser_obj()` nowhere), and a class was said to be guessed from the
     longest matching prefix (no such guess exists: the class comes from the
     parse, `method_classifier.py:474`).  Both rows stay -- the live question
     each one asks is real -- and both now say what the code does, with a test
     behind the new sentence (`test_colors.py` holds the caption and the absence
     of the object form).

     The other half of the round was §5's third shape of number.  The `literals`
     walk reads a default argument and a comparison, and round 192 read every
     integer literal by hand, but a number an *operator* scales by was in
     neither: `udm.offset // 8` is the type system's bit-to-byte unit
     (`typeinf.hpp:5468`, "member offset in bits"), `ver // 100` the two digits
     of `IDA_SDK_VERSION` (`pro.h:36` writes 950), `"=" * 78` a rule's width,
     and `& 3` the mask an address must survive.  §5 has rows for all of them
     now -- the `8` with its five sites, the `100`/`10`, the nine column widths
     whose presentation the prose had described and the table had not cited --
     and `tests/test_hygiene.py` walks the arithmetic of the package and fails
     on a site §5 does not cite, so the next such number is a red check and not
     a paragraph.

     The numbers: 1935 tests became 1940 -- the caption test, the arithmetic
     walk with its self-check, and the two of
     `tests/test_docs.TestTheFourLists` that recount these rows -- the section
     count went from 163 to **164**, and no statement of the package changed:
     this round is two tests of a call and of a number, and the tables they
     hold.

165. **The handlers that catch everything around a call of this package's own
     (round 210).**  Round 54 asked what a handler *says* and round 165 where it
     *lives*; nothing had asked what it *guards*.  A broad `except` is right at a
     door this code does not own -- an IDAPython call that can raise anything, a
     file, a JSON document somebody else wrote -- and it is wrong around this
     package's own arithmetic, where the only way it can fire is a bug of ours,
     which then disappears into a fallback value.

     The walk is the syntax tree: an `except Exception` whose `try` body calls a
     function defined in the same module, or a method of `self`.  On this tree
     it finds **26 handlers, guarding 29 calls, in 10 modules**, and
     `tests/test_broad_handlers.py` holds them in one table.  `ida_compat.<x>()`
     is deliberately *not* "this package calling itself": that module is the
     boundary, and its own handlers are in the table like any other.

     What the walk answered, and how each answer is checked rather than
     asserted:

     | Kind | Calls | The handler may catch everything because | The test looks for |
     | --- | --- | --- | --- |
     | **body** | 11 | the IDA call is in the `try` body itself.  The package function such a handler also calls -- `_warn`, `_failed` -- is what runs when IDA answers `False`, not what is guarded | the anchor in the handler's own `try` body |
     | **function** | 14 | the IDA call is one level down, inside the guarded function: `get_chooser_data()` is `get_chooser_rows()` (`kernwin.hpp:7462`), `_get_func_cmt()` is `ida_compat.get_func_comment()`, `write_document()` is `open()` | the anchor in the source of the named function of that module |
     | **callback** | 3 | a destructor must not raise, and a timer callback that raises is a timer IDA keeps calling | the function is a `__del__` or a `__call__` |
     | **repair** | 1 | the load's record is repaired and the exception **re-raised**: nothing is swallowed (round 129) | a bare `raise` in the handler |

     The anchors are literal names and are looked for where the row says they
     are, so a row cannot outlive the call it names: `tif.set_named_type`,
     `ida_kernwin.register_action`, `json.loads`, `open(`, `idautils.XrefsTo`,
     `ida_name.demangle_name`, `ida_idaapi.require`.  A new broad handler around
     package code fails the walk until it is given a row.

     The census of the bucket it came from, for the record: the package has
     **156** `except Exception` handlers, of which **97** say nothing (each on
     the list of `tests/test_silent_handlers.py` with a category).  The 26 above
     are the subset where a package function is what sits between the handler
     and IDA -- the shape that would hide a bug of ours -- and each of the 26
     turned out to be a door.  None of the other three buckets moved: §1's six
     "not implemented", §5's 24 numbers and §6's 8 doubts (7 open, each with a
     probe) are the same rows as in item 164, and what stays open is the six
     rows of `docs/real-ida-checks.md` no offline test can settle.

     The numbers: 1940 tests became 1947 (the seven of the new file), the
     section count went from 164 to **165**, and no statement and no branch of
     the package changed -- this round is one walk, its table, and the sentence
     in §8 of the inventory that the walk reads.

     One more answer came out of the same round, from the *shuffled* run rather
     than from a walk.  With seven tests added, seed 4 landed
     `tests/test_port_file_checks.py` after a test that reloads the plugin, and
     its `test_the_two_files_share_the_one_rule` failed: it compared
     `assertIs(pci_port.is_a_version, pci_config.is_a_version)`, and
     `ida_idaapi.require()` reloads the module it is given, so after any reload
     of `pci_config` the port file's alias (`pci_port.py:1057`) holds the
     function of the previous module.  The rule is pure and the behaviour is
     unchanged; what was wrong was the test, which asked for one *object* where
     round 194's claim is one *body*.  It reads the port file's source now: the
     port may name the rule, and it may not define it again.

166. **The two ways a call dies before it runs (round 211).**  Nothing in this
     repository counted either of them.  `pyflakes` reads names, the six walks
     of `docs/inventory.md` read what they are pointed at, and coverage says
     which lines a run entered -- but a call with one argument too many sits in
     a branch no test enters until a user reaches it, and then the plugin dies
     of a ``TypeError`` inside a message that was supposed to explain a failure.
     A template with a placeholder its call does not fill is the same thing with
     an ``IndexError``.

     Both are decidable from the syntax tree, so `tests/test_the_calls.py`
     decides them:

     | The walk | What it reads | Round 211 |
     | --- | --- | --- |
     | **the arguments** | every call of a function this package defines -- a bare name in the same module, `self.method()`, `Klass.method()`, an imported name -- against that function's signature: too many positional arguments, a required one nobody passes, a keyword the function does not take, a name given twice | **3081** calls resolved in the package, the plugin and the suite; **0** wrong |
     | **the placeholders** | every ``"…".format(…)`` and every ``"…" % (…)``: an automatic ``{}`` or an index ``{2}`` the call does not fill, the names of a ``"{name}"`` no keyword gives, a ``%s`` with no value | **607** templates, **567** countable and all filled, **40** the walk cannot count |

     Which of a function's parameters is implicit is the part that is easy to
     get wrong, and the walk is told all three: `@staticmethod` takes none,
     `@classmethod` takes `cls`, a plain method takes `self` -- and a plain
     method called on its *class* (`ApiCase.setUp(self)`) is handed the instance
     by the caller, so nothing is implicit there.  The first run of the
     arguments walk is what showed how much that matters: it reported **523**
     calls that could not run, and not one of them was real -- it had read a
     module-level `build()` and a *method* of the same name as one function (87
     of the 523), and it had taken a keyword for a positional.  That is why each
     walk is also fed a source that is wrong in every way it knows, and has to
     say so: a checker that stopped checking would otherwise pass quietly, which
     is the failure mode this file exists to prevent.

     What it does not read, and says so: a call on an object whose type it does
     not track (`u.get_refs_to()`), a ``*args``/``**kwargs`` site, and a
     function a decorator wraps into another signature (this package uses only
     `staticmethod`, `classmethod` and `property`).  The 40 templates it cannot
     count are the same shape -- a ``.format(*tuple)``, or a ``%`` whose
     right-hand side is a name the walk does not follow to its assignment -- and
     the test names all forty rather than letting the blind spot be a silence.

     Nothing else moved, and the four buckets are the ones item 164 tabulates:
     §1 of the inventory is still **6**, §5 still **24**, §6 still **8** with
     **7** open and probed, and the unknown list is the SDK comparison's three.
     What is left unsettleable offline is the same six rows of
     `docs/real-ida-checks.md`.

     The numbers: 1947 tests became 1956 (the nine of the new file), the
     section count went from 165 to **166**, and no statement and no branch of
     the package changed -- this round is two walks and their self-checks.
     (Round 212 took this file out of its own walk -- item 167 -- so the three
     figures above read 3081, 607 and 567 where round 211 first printed 3111,
     614 and 574.  The files counted are the same, minus the one counting.
     Round 213 reads every file of the repository: 3518, and 807 with 723
     countable -- item 168.)

167. **The names a call asks IDA for (round 212).**  Round 211 read what a call
     is *given*; nothing read what a call *asks for*.  Every call into IDA names
     a module attribute, and `pyflakes` cannot see it: `ida_bytes.get_32bit` is
     an attribute of a module the checker does not import, so a misspelt name is
     green in the suite and an ``AttributeError`` in IDA -- at the moment a user
     right-clicks a structure, in the branch no test enters.  The probe shape is
     worse than the call: `getattr(ida_kernwin, "get_chooser_rows", None)` is
     *written* to fail on an older IDA, so if the name is wrong the fallback is
     taken on every version, for ever, and the feature it guards is quietly off
     with nothing to say so.

     The model under `tests/mock_ida/` is held to the 9.5 SDK by
     `tools/sdk_check.py` (`signatures`, `surface`, `constants`); what was
     missing was the other end of that chain, the package against the model.
     `tests/test_the_calls.py` reads it from the syntax tree:

     | The walk | What it reads | Round 212 |
     | --- | --- | --- |
     | **the names** | every `ida_x.name` / `idc.name` / `idautils.name` in the package, the plugin and the suite, resolved through the file's own imports, plus every `getattr(ida_x, "name", …)` probe | **268** names over **17** modules, **607** calls, **26** probes; **0** missing from the model |
     | **the calls** | each of those calls against the model's signature for that name: more positional arguments than it takes, or the name resolving to a class or a constant that cannot be called | **607** calls, **0** wrong |

     One name is not in the model and is not wrong: `ida_idaapi.IDA_SDK_VERSION`
     is exported by ``ida_pro`` (`pro.h:36` defines it; `tests/mock_ida/ida_pro.py:3-4`
     records the export), and `harness.reset_modules()` deletes it from
     `ida_idaapi` if a test put it there -- which is exactly what
     `tests/test_qtutils.py` probes for.  It is the walk's `ELSEWHERE` list, the
     list has one entry, and a test holds it to that: the model still has the
     name in `ida_pro` and still does not have it in `ida_idaapi`.  Every other
     name in the list would be a misspelling.

     The walk had to stop reading its own file.  A gate that counts itself moves
     its numbers with every edit of its own text -- it did, twice in this round,
     as the new tests were written -- so `_sources()` skips
     `tests/test_the_calls.py`, and the on-disk test compares against the
     directory *minus* that file.  That is the one thing this round took away:
     item 166's three figures, restated above.

     Three of the four buckets were asked again first, and are where round 211
     left them: §1 of the inventory is still **6**, §5 still **24**, §6 still
     **8** with **7** open and probed, and the unknown list is the SDK
     comparison's three.  The checks behind that sentence, each a walk and not a
     reading: the model's mutable module-level globals against
     `harness.reset_modules()` (11 names, all there); every loop and
     comprehension over a `set` literal or a `set()` -- none joins, formats or
     appends what it produced, so there is no order to be wrong about; the
     **140** `getattr(module, "NAME", default)` sites, whose **30** distinct IDA
     names were all found in the SDK tree; and this round's 268 names, which the
     model resolves.  What is left unsettleable offline is unchanged: the six
     rows of `docs/real-ida-checks.md`.

     `repo_file()` has one silent handler of its own -- `os.path.isfile()` has just said
     the file is there and `open()` refuses it -- so the tools' list of silent
     handlers went from six to seven, with its category like every other one.

     A citation had to learn a new address, too.  This item cites the *model*
     -- ``tests/mock_ida/ida_pro.py:3-4``, which is where the sentence about
     `IDA_SDK_VERSION` is answered -- and the citation checker reported it as
     "no such file in the SDK": `local_files()` is a list of *basenames* and
     leaves the model's folder out on purpose, because the SDK has ``idc.py``
     and ``ida_kernwin.py`` of its own.  `tools/sdk_check.py` looks under the
     repository root now for a name the SDK does not have -- ``repo_file()``,
     with the line number checked against the file and ``..`` refused, so a
     citation into this repository is as checkable as one into the header.  The
     SDK is still tried first, so nothing about the old reasoning moved, and the
     count of citations went from **1416** to **1426** with **0** hard errors.

     The numbers: 1963 tests (1956 became 1960 with the four of the new walk and
     1963 with the three of `repo_file()`), the section count went from 166 to
     **167**, and no statement and no branch of the package changed.  (Item 168
     found that this walk counted its 607 calls without fitting one of them, and
     reads every file of the repository now: 625 calls, 557 of them fitted.)


168. **A walk that counted and did not check (round 213).**  The previous item's
     third walk reported **607** IDA calls and **0** wrong.  Both figures were
     true, and the second one was empty: the check was
     ``_definitions(ast.parse(sources[other]))``, ``sources`` held no
     ``ida_*.py`` at all -- the walk read the package, the plugin and
     ``tests/*.py`` -- and ``other`` is a *module* name where the sources are
     keyed by *file*.  Every call fell out at "a constant or a class: no
     signature to fit", which is counted, and a call that is counted and skipped
     looks exactly like a call that was checked.  Round 212's number was a count
     of calls it had never fitted to anything.

     Three things were wrong and each is fixed by a test that would have to fail:

     | What | Why nothing caught it | Round 213 |
     | --- | --- | --- |
     | the file set | the walk's list of folders was the package, the plugin and ``tests/*.py`` -- ``tools/`` (where `ida_probe.py` runs inside IDA and nowhere else, and where round 189 found a call that could not run) and the model under ``tests/mock_ida/`` were read by no walk of this file | every ``.py`` file of the repository: **76** files, and the test asks the *directory*, so a fifth folder is read the day it appears |
     | the source lookup | ``sources[other]`` with ``other`` a module name; the dict is keyed by file name, so the lookup answered ``None`` and the call was skipped as "no signature" | ``sources[other + ".py"]``, and `test_a_name_imported_from_an_ida_module_is_read_too` hands it a model source, so a missing definition is a *red* test and not a silence |
     | the ``from`` import | ``from ida_bytes import get_32bit`` put the *function* name into the module-alias map, so ``get_32bit(...)`` -- a bare name -- was never looked at | `_ida_functions()`: the name is checked against the model and the call is fitted to it.  No file of this repository uses the form today, which is why it was safe to be wrong about it |

     The walk now fits **557 of the 625** IDA calls against a model signature;
     the other **68** name a constant, a class or a field, which has no
     signature to fit, and are counted as such.  Six calls are skipped on
     purpose: `tests/test_apidocs.py` calls ``set_dock_pos(..., size=1)`` inside
     ``assertRaises`` because the 9.5 signature has no ``size`` and the model
     must refuse it -- the one call in the repository that is wrong by design,
     and a walk that reported it could only be silenced by switching off the
     check it exists to perform.  A missing name is reported once, by the sweep
     over the names, with the name; the call and the name are one fact.

     Reading the whole repository moves the other two walks as well, and the
     numbers are the honest ones now rather than the package's: **3518** calls
     fitted (was 3081), **807** templates (was 607) with **723** countable and
     all filled and **84** the walk cannot count, and **277** IDA names over
     **17** modules (was 268 over 17) with **625** calls and **26** probes.  The
     three of the four buckets are where round 212 left them: §1 of the
     inventory is still **6**, §5 still **24**, §6 still **8** with **7** open
     and probed, and the unknown list is the SDK comparison's three.

     One thing this round cost: `UNCANNOT_COUNT` went from 40 to 84, because 44
     more templates are of a shape the walk cannot count (a `%` whose right-hand
     side is a name).  Each is still checked to really be a template, and the
     count is still held so that a new blind spot is red rather than silent.

     The numbers: 1963 tests became **1966** (three of the new checks), the
     section count went from 167 to **168**, and no statement and no branch of
     the package changed.

169. **The gates' own coverage (round 214).**  Every round measures the
     *package*: 5787 statements, 87 missed, 2328 branches, 141 partial, 97%.  The
     gates are code as well, and nothing had ever measured them.  Measured for
     the first time with ``coverage run --source=tools tests/run_tests.py``:

     | Tool | Statements (missed) | Branches (partial) | Cover |
     | --- | --- | --- | --- |
     | `tools/inventory_check.py` | 387 (2) | 166 (2) | 99% |
     | `tools/rows_check.py` | 164 (1) | 102 (2) | 99% |
     | `tools/sentences.py` | 152 (2) | 82 (2) | 98% |
     | `tools/ida_probe.py` | 108 (1) | 18 (1) | 98% |
     | `tools/sdk_check.py` | 1912 (379) | 1122 (112) | 78% |

     **84% overall**, and the one that is not close to a hundred is the one that
     reads an ida-sdk checkout this suite does not have.  Of the six missed lines
     in the other four, four were the same line: ``if __name__ ==
     "__main__": sys.exit(main())``.  `tests/test_the_gates.py` had called every
     gate's ``main()`` since round 178 -- the argument parser, the summary, the
     exit *status* -- but a coverage run cannot follow a subprocess, and that
     line only exists in a subprocess.  Nothing was missing; nothing had looked.

     The other two were branches this repository gives no input for, and both are
     the kind that stays green for ever:

     | Where | What never ran | Why it matters |
     | --- | --- | --- |
     | `inventory_check.py` `_nothing()` | the ``value is None`` answer -- a handler that ends in a bare ``return`` | it decides whether a silent handler is silent; not one of the package's 97 ends that way, so a handler that gained one would be read by code no test had run |
     | `sentences.py`'s walk over the strings of the tests | the ``ast.JoinedStr`` branch -- an f-string | an f-string's sentence would have gone into the count unseen, which is the one thing the tool exists to prevent |

     `TheTwoBranchesNoRepositoryInputReaches` feeds both the input the
     repository does not have, and `TheGatesAsPrograms` runs the tools as
     *programs*: ``--help`` for the four that parse options, the wrong ``--root``
     (exit 2 and the name of the missing folder, not a green line about an empty
     repository), ``rows_check.py`` answering exit 1 with the one complaint it
     has, and `tools/ida_probe.py` -- the file that otherwise only runs inside
     IDA -- executed as a script against the model: seven rows printed, not one
     of them from its own handler.

     Three of the four buckets are where round 213 left them: §1 of the
     inventory is still **6**, §5 still **24**, §6 still **8** with **7** open
     and probed, and the unknown list is the SDK comparison's three.  The
     numbers of item 168 move by six calls and one template -- the new tests are
     code the walks read as well: **3524** calls, **808** templates with **724**
     countable.

     A coverage run of the suite will still report those lines, and says nothing
     about them being unrun: it does not follow a subprocess.  What the round
     measured is which of them *could* be reached from a test at all, and four of
     the six could not, for a reason that is not a defect -- ``sys.exit()`` takes
     the interpreter with it.

     The numbers: 1966 tests became **1972** (six of the new checks), the section
     count went from 168 to **169**, and no statement and no branch of the
     package changed.

170. **The two surfaces no round had measured: the model, and the layer's own
     branches (round 215).**  Every round reports the *package's* coverage.  The
     tests do not run on IDA: they run on a model of it (20 modules under
     `tests/mock_ida`) and, under the model, on `ida_compat.py`, the file that
     decides what an IDA 7.x and an IDA 9.5 have in common.  Neither had been
     measured for itself.

     The model, with ``coverage run --branch --source=tests/mock_ida
     tests/run_tests.py``:

     | Module | Statements (missed) | Branches (partial) | Cover |
     | --- | --- | --- | --- |
     | `ida_search` | 19 (7) | 6 (0) | 48% |
     | `ida_ida` | 19 (7) | 4 (0) | 52% |
     | `ida_loader` | 16 (5) | 6 (1) | 55% |
     | `idc` | 62 (19) | 18 (6) | 64% |
     | `structstore` | 66 (11) | 20 (4) | 76% |
     | `ida_typeinf` | 334 (51) | 86 (17) | 83% |
     | `ida_auto` | 6 (1) | 0 (0) | 83% |
     | `idautils` | 32 (3) | 16 (2) | 85% |
     | `ida_bytes` | 127 (14) | 22 (3) | 86% |
     | `ida_dirtree` | 189 (20) | 50 (7) | 87% |
     | `ida_nalt` | 40 (5) | 0 (0) | 88% |
     | `image` | 167 (15) | 44 (7) | 89% |
     | `ida_idaapi` | 37 (4) | 2 (0) | 90% |
     | `ida_segment` | 74 (5) | 10 (0) | 94% |
     | `ida_name` | 110 (4) | 42 (4) | 95% |
     | `ida_kernwin` | 490 (15) | 128 (10) | 96% |
     | `ida_funcs` | 93 (1) | 18 (1) | 98% |
     | `ida_idp`, `ida_pro`, `ida_xref` | 7, 1, 14 (0) | 0 (0) | 100% |
     | **all 20** | 1903 (187) | 472 (62) | **88%** |

     A line of the model that nothing runs is a claim about IDA that nothing
     checks, and **21** module-level model functions never execute at all.  The
     package calls exactly one of them -- `idautils.DataRefsTo()`, the fallback
     in `method_classifier.get_ref_funcs()` -- and asking the model directly
     found that it was wrong.  The real function is three lines: a
     ``xrefblk_t`` and ``yield from xref.drefs_to(ea)`` (idautils.py:80-94); the
     generator the SWIG layer builds that from (xref.i:43) steps
     ``get_first_dref_to()``/``get_next_dref_to()`` (xref.hpp:301-311) and
     yields the from-address of every *data* reference -- ``dr_O`` = 1 through
     ``dr_I`` = 5, the ``dref_t`` enum (xref.hpp:66-84).  The model asked for
     ``xref.type == 1``, which is ``dr_O`` alone, so it dropped ``dr_W`` and
     ``dr_R``: exactly the write reference a constructor makes when it stores
     the vftable into ``this``, and the read the code makes when it looks the
     class up again.  Nothing saw it because the only test that reaches the
     function replaced it with a lambda -- a model that is only ever replaced
     cannot be wrong in a way a test would see.

     Fixed the way the SDK puts it: the model's ``DataRefsTo()`` now takes one
     argument (as ``idautils.py:80`` does) and delegates to its own
     ``XrefsTo(ea, XREF_DATA)`` -- one window for one question, instead of two
     filters that disagreed.  The model's data window stays ``dr_O``..``dr_I``;
     ``dr_S`` (xref.hpp:84, "reference to enum member") is outside it, and a
     vftable or an RTTI structure is never reached by one, which is the
     narrowing the model states rather than hides.
     `TestThePathsNoRunHadTaken.test_the_model_answers_the_data_walk_the_fallback_stands_on`
     asks the model, then asks the package's fallback on the same data: a
     `dr_O` and a `dr_W` reference come back, a code reference does not.

     The layer, the same way: `ida_compat.py` was at **616 statements, 19
     missed, 224 branches, 23 partial (95%)**, and it is now at **1 missed and 2
     partial (99%)**:

     | Line(s) | What it answers | The test that reaches it |
     | --- | --- | --- |
     | `177` | `import ida_struct` succeeding -- the module IDA 9.0 removed, and the flag that picks the backend | a reload of the module with one put in `sys.modules`, and a reload with it taken away again |
     | `301`, `304`, `307` | `base_class_names()`: not a struct, no details, no details on the type id | a `tinfo_t()` that is not a UDT, and a struct whose `get_udt_details()` answers False |
     | `336` | `_udm_index()` on a type with no member list | `_set_member_type()` on such a type |
     | `351`, `355` | `_ptr_to()`: `create_ptr()` refused, plain and `ptr32` | `create_ptr` patched False |
     | `382`, `397`, `403` | `_set_member_type()`: no such member, `set_udm_type()` False, the four-argument form raising and the two-argument one refusing | the four cases, one each |
     | `434`, `449` | `get_func_comment()`/`set_func_comment()` without the `_ea` forms | the two attributes deleted from the model |
     | `868` | `chcol()` without `ida_kernwin.Choose` | the attribute deleted |
     | `1030`, `1045` | `_create_struct_typeinf()`: `create_udt()` False, `add_udm()` False | both patched |
     | `1099` | `_existing_struct_matches()`: the right size, no readable member list | `get_udt_details` patched False |
     | `1209` | `apply_member_types()` with no structure | called with `None` |
     | `1313` | `apply_struct()`: `create_struct()` refused and `get_type_by_tid()` False | both patched, and the address recorded as untyped with both reasons |
     | `992`, `707` | two branches nothing can take -- see below | one test each, asserting the invariant that makes them dead |

     Two branches of the layer are **unreachable**, and the round is the two
     tests that say why rather than a line deleted to make a number look better.
     `_create_struct_legacy()` ends its member walk with an ``else: code = 0``
     for a kind it does not know, and ``compute_layout()`` has already raised a
     ``KeyError`` for that kind one function earlier
     (`ida_compat.py:269`) -- so no caller can produce the input, and the day
     the lookup becomes permissive the test that asserts the ``KeyError`` is
     what fails.  `register_menu_action()`'s ``if registered:`` is reached only
     after a first `register_action()` that answered False was tried again and
     answered True -- a second False returns before the attach -- so the branch
     that would skip giving the name back has no input either, and
     `test_a_name_that_never_registered_never_reaches_the_attach` is the
     early return it stands on.

     Two of the eleven tests written first were **wrong in the way this file
     exists to catch**, and the run said so: ``harness.define_class_type(name,
     ())`` builds a structure with no members, so ``_set_member_type(..., "m")``
     answered False at ``_udm_index()``'s −1 and never reached the shimmed API
     -- one test passed for the wrong reason and its twin failed for the right
     one.  Both now build the structure with ``ida_compat.create_struct()`` and
     a real member list, and reach the line they name.

     The rest of the number: the package went from 5787 statements, 87 missed,
     2328 branches, 141 partial (97%) to **5787, 69 missed, 2328 branches, 120
     partial (98%)** -- 18 statements and 21 branch sides, none of them by a
     line added or removed.  The walks read the new tests too: **3527 calls, 0
     wrong**, **808 templates, 724 countable and all filled, 84 the walk cannot
     count**, and **277 names over 17 modules, 631 calls, 26 probes, 0
     missing**.  Three of the four buckets are where round 214 left them -- §1
     of the inventory is still **6**, §5 still **24**, §6 still **8** with **7**
     open and probed, and the unknown list is the SDK comparison's three -- and
     the round is the measurement of the two surfaces those buckets were never
     asked about.

     The numbers: 1972 tests became **1996**, the section count went from 169 to
     **170**, and no statement and no branch of the package changed hands.

171. **The C++ the binding is generated from is a signature too (round 216).**
     The ninth walk of the four buckets found them where round 215 left them --
     §1 of [`docs/inventory.md`](/docs/inventory.md) still **6**, §5 still
     **24**, §6 still **8** with **7** open and probed -- except the fourth: of
     the **305** names the SDK comparison called *unknown*, **76** were names
     the SDK answers for all along.

     `signatures` read the Python the SDK ships: `apidoc/`, `pywraps/py_*.py`,
     `python/`.  But a Python binding is generated from C++, and the C++ carries
     the signature in two more places the check never looked at:

     * a `pywraps/py_<stem>.hpp` defines the functions the binding *rewrites*,
       and a `swig/<stem>.i` puts one in the place of a function it `%ignore`d:
       ``%rename (validate_name) py_validate_name;`` (name.i:70-71), whose body is
       ``PyObject *py_validate_name(const char *name, nametype_t type, int
       flags=SN_NOCHECK)`` (pywraps/py_name.hpp:48-55);
     * a module-level function the binding passes through is declared in its
       module's header, with the shape `declaration_shape()` already reads for
       the call-site walk (`ida_bytes.get_full_flags()`, the `is_*` predicates,
       the `bool ida_export apply_tinfo(...)` family).

     Both are routes of `check_signatures()` now, and the comparison has a
     direction of its own, `model_fits_declaration()`: **every call the model
     accepts must be a call the declaration accepts** -- the declaration requires
     no more than the model requires, and accepts no fewer arguments than the
     model accepts.  A model more permissive than IDA is the direction that
     hurts, because the test passes and the plugin raises.

     | What | Before | After |
     | --- | --- | --- |
     | compared with a documented Python signature | 63 | 63 |
     | compared with the C++ declaration | 0 | **76** (1 a `pywraps/` wrapper, 75 a header) |
     | not resolvable | 207 | **131** (85 neither layer nor header mention, 36 protocol, 10 elsewhere) |
     | with a different number of required arguments | 0 | **2 found, 2 fixed** |
     | the unknown bucket | 305 | **229** (131 + 90 surface + 8 constants) |

     The two it found were the two the document had given up on: item 31 said
     "their Python arity exists nowhere in the SDK, and comparing them against
     the C++ parameter counts would be a guess dressed as a check".  The guess
     held for 75 and failed for two:

     | Model function | What it had | What the SDK has |
     | --- | --- | --- |
     | `ida_typeinf.apply_tinfo(ea, tif, flags=0)` | `flags` optional | `bool ida_export apply_tinfo(ea_t ea, const tinfo_t &tif, uint32 flags)` (typeinf.hpp:2795-2798): three required, and every use in the SDK's own examples passes the third |
     | `ida_typeinf.parse_decls(til, decls, printer=None, hti_flags=0)` | two optional | `int ida_export parse_decls(til_t *til, const char *input, printer_t *printer, int hti_flags)` (typeinf.hpp:2248-2252): four required -- the printer is required even when it is `nullptr`, which the header's own docstring says |

     A test could have called either of them with fewer arguments than IDA
     takes, and passed.  Both are three- and four-argument functions in the model
     now, and `signatures` is green on the real SDK: 76 declared, 0 with a
     different required count.

     What the route deliberately does *not* read: a method of a class.  The
     header states it without the class prefix (`size_t get_size()` inside the
     body of `tinfo_t`) and without a declaration marker, so the reader would
     have to guess which class a line belongs to; a wrong shape is worse than no
     comparison, and the methods stay in the remainder (36 protocol methods, 10
     names another class documents).

     Eight tests hold the route where it is (`tests/test_sdk_check.py`,
     `TestTheDeclarationIsASignatureToo`), on a stand-in SDK of one header, one
     `pywraps` wrapper and the `swig` line that renames it: a model that takes
     fewer arguments than the header requires is reported with both numbers, one
     that matches is silent, one that takes more than the prototype accepts is
     reported, the wrapper's shape is read and compared, a name in neither place
     stays unknown, a method is not read out of the header, and
     `model_fits_declaration()` is pinned in all four of its answers.

     The numbers: 1996 tests became **2004**, the section count went from 170 to
     **171**, and no statement and no branch of the package moved (the two
     functions fixed are in the model).  The citations are 1451 -- six of them
     are this item and the two prototypes it quotes -- of which 1007 name a
     symbol and 319 point into code, and `counts` agrees with all fifteen
     summary lines.

172. **A method's signature is in the body of its class -- and two classes were
     read wrong (round 217).**  Round 216 said a method could not be compared
     with a declaration: "the header states it without the class prefix
     (`size_t tinfo_t::get_size()` is written `size_t get_size()` inside the
     class body, with no declaration marker), so the reader would have to guess
     which class a line belongs to".  The model does not have to guess: the key
     names the class.  `ida_typeinf.tinfo_t.get_size` says both the module and
     the class, and `class_declarations()` (round 207) already reads a class
     body out of the headers by name -- it was written for the callbacks the
     export list does not spell out, and nothing had asked it about the model.

     Wiring it in is four lines of `declaration_arity()`:

         parts = key.split(".")
         if len(parts) == 3:
             return "class", class_declarations(sdk, parts[1]).get(parts[2], [])

     What it found first was not a model defect but **two ways
     `header_class_at()` had been reading the wrong bytes**, and they had been
     there since round 206:

     | What the header says | What the reader did | What it cost |
     | --- | --- | --- |
     | `class tinfo_t;   // type info object` (typeinf.hpp:109) | took the *forward declaration* for the class, because the line ends with a comment and not with `;` | `tinfo_t` resolved to a 594-byte stump of the header and had 53 members, none of them `get_size()` |
     | `class idaman tinfo_t { ... struct type_attr_t { ... }; ... };` | cut the body at the **first** `^};`, which is the nested `type_attr_t`'s | 53 members instead of the 325 the header declares; `pure_virtuals()` and `header_members()` read the same stump |

     Both are fixed: a declaration whose statement (the line before its `//`)
     ends with `;` is skipped, and the body ends at the brace that balances the
     class's own.  `tinfo_t` now reads 325 members and 391 declarations out of
     typeinf.hpp:3123, and the classes round 206/207 read (`dirspec_t`,
     `plugmod_t`, `plugin_t`, `dirtree_t`) were never nested, which is why the
     bug never showed: the `overrides` numbers did not move by one.

     The comparison then covers **51 methods**, all of them fitting: a method
     fits when the C++ requires no more than the model and accepts no fewer
     arguments, and not one of the 51 was wrong -- `tinfo_t`'s twenty
     (`get_size`, `create_ptr`, `find_udm`, `set_named_type`, …),
     `segment_info_t`'s six, `dirtree_t`'s ten, `refinfo_t`'s four,
     `value_repr_t`'s three, `udm_t`'s three, `udt_type_data_t.size`,
     `dirspec_t.rename_inode`, `plugin_t.init`, `plugmod_t.run`.  That is the
     answer round 216 could not give, and it is worth saying what kind of answer
     it is: a *count* of parameters, not a type.  `tinfo_t.create_udt(self,
     ...)` is compared with `bool create_udt(const udt_type_data_t &udt)` and
     agrees on the number of arguments while the two take different things --
     the same limit every shape in this document has (§4.37), written down here
     so that the 127 does not read as more than it is.

     The numbers: 127 compared with the C++ declaration (75 a header, 51 a
     class, 1 a `pywraps/` wrapper), 0 with a different number of required
     arguments, and the unknown bucket **229 -> 178** (80 callables -- 41 names
     neither the Python layer nor a header mentions, 36 protocol methods, 3 a
     name that belongs elsewhere -- + 90 surface names + 8 constants).  What is
     left in the first group is the model's own machinery: `ida_bytes._kind`
     and `_ea`, `ida_dirtree._norm`, `dirtree_t._children`, and the whole of
     `_StdDirtree`, which is the model's Python implementation of a dirspec and
     has no C++ counterpart by design.

     Five tests hold it (`tests/test_sdk_check.py`): a method read out of its
     class's body and counted as such, one the model does not fit (reported
     with both numbers), and `TestWhereAClassBodyEnds` on the two bugs -- a
     forward declaration with a comment is not the class, a nested class does
     not end the body, and the members come out whole.

     The figures: 2004 tests became **2008**, the section count 171 became
     **172**, and the walks read the new tests (**3544 calls, 0 wrong**).  No
     statement and no branch of the package moved -- the two fixes are in a
     tool, and no test of the package's own code is what holds them.

173. **A cast is a number, and §5's fifth column is a claim (round 218).**  Two
     small holes, both of them a list that was trusted rather than read.

     The first is in `constants`.  Eight names of the model had "no integer form
     in the SDK", and two of them had one all along: `BADADDR` is `ea_t(-1)`
     (pro.h:523) and `BADIDX` is `uval_t(-1)` (dirtree.hpp:52), and the reader
     gave up at the cast.  `_evaluate_casts()` reads it now -- the type is
     dropped and the value wrapped to 64 bits, which is what the model's
     `ea_t(-1)` is (`0xffffffffffffffff`) and what an unsigned C cast does --
     and both spellings are read (`ea_t(-1)` and `(ea_t)(-1)`), a nested one
     too (`ea_t(uval_t(-1))`, peeled from the inside out by a loop that matches
     the parenthesised form first).  What that buys is a comparison:

     | | Before | After |
     | --- | --- | --- |
     | integer constants compared | 269 | 269 |
     | of them agreeing with the header | 261 | **263** |
     | names "no header writes" | 8 | **6** |
     | what is left | `BADADDR`, `BADIDX` and the model's own six | the model's own six (`KIND_CODE` … `WAIT_CALLS`) |

     The two rows of `UNRESOLVED` went with them, and the check reports a stale
     row: an entry that explains a name no header lacks any more is an answer
     that has outlived its question.  The unknown bucket is **176** now.

     The second is §5's fifth column.  Every row of *hard-coded numbers* names
     the test that holds the bound -- `test_ui.py`
     `test_a_long_name_is_shortened_but_stays_unique`, `test_rtti.py:531`,
     `test_qtutils.py:289-301` -- and nothing had ever read it: the first column
     was compared with the code (round 199) and the site of each row (round
     209), but the *proof* the row offers was prose.  A renamed test, a deleted
     file or a line citation that moved all leave a row claiming something no
     run checks.  `tests/test_hygiene.py` `TestTheTestsSectionFiveNames` reads
     the column now, four ways:

     | The cell says | What is asked of it |
     | --- | --- |
     | `test_ui.py` (or the bare `test_utils`) | the file is there |
     | `test_a_record_of_another_version_is_refused` | that function is defined in the file the row names (or, when the row names none, anywhere in `tests/`) |
     | `TestTheHierarchyCount` | that class is defined there too |
     | `test_rtti.py:531`, `test_qtutils.py:289-301` | the line (or the range) is inside the file, and holds code rather than a blank line or a comment |

     All 24 rows pass, which is the answer the round was for: the column says
     what it means.  Five tests hold the gate itself -- the table read whole,
     and three doctored copies (a test name with one word changed, a file name
     that does not exist, a line past the end of the file), each of which must
     be refused with the row that has it.  The row-and-line reading is the same
     shape round 72 gave the citations and round 209 gave §5's sites, and it
     closes the last column of that table.

     The figures: 2008 tests became **2014**, the section count 172 became
     **173**, and no statement and no branch of the package moved -- the cast
     reader is in a tool and the new gate is a test.  The citations are 1465,
     `pro.h:523` and `dirtree.hpp:52` among them now that the two rows are
     gone from `UNRESOLVED` and quoted in this item instead.

174. **The statements no run executes, named (round 219).**  §7 has counted them
     since round 163 -- 69 of them, 60 after this round -- and §10's prose argued
     what *kind* of thing they are, but no list named one.  A count is not an
     answer to "which code has no run taken it": one number covers a line that is
     dead and a line that is a test nobody wrote, and the same sentence was being
     said about both.

     The list is a command's now (`inventory_check.py missed --coverage <json>`,
     `--update` to write it), and it holds every one of the 60 with the function
     it sits in: §12 of [`docs/inventory.md`](/docs/inventory.md).

     Reading it was worth it, because the first shape it showed was a defect of
     the tests.  Nine of the 69 were `counters = {}` -- the second half of
     `if counters is None:`:

     | Module | The functions | What their docstrings promise |
     | --- | --- | --- |
     | `pci_annotate.py` | `set_code_comment`, `set_func_comment`, `set_type_comment` | "``counters`` is the dict a run collects its losses in; a caller that does not care passes nothing" |
     | `pci_port.py` | `_read_comment`, `_method_comment`, `vftable_record` | "a caller that does not care passes nothing, and the losses are still said once" |
     | `method_classifier.py` | `_flag_refused`, `rename_vftable_ref_funcs`, `rename_vfuncs` | the counter the *Lib* column and the port file both read |

     Every one of them promised that the parameter is optional and no test had
     ever left it out: the call sites all pass a dict.  Nine tests do now, one per
     function -- the comment writers write a second comment over their own, the
     renamers run with no dict, `_flag_refused` prints its one line -- and the
     nine lines are executed.  §10's branch table moved with them (120 partial
     branches -> **111**): each of the nine was the other half of one condition.

     What is left is of three kinds, and §12 names each with its function:

     | Kind | Examples from the 60 | What settles it |
     | --- | --- | --- |
     | a refusal of IDA's the mock cannot produce | `pci_annotate`'s `set_cmt()` answering `False`, a comment read that raises, `_create_struct_legacy`'s `code = 0` | row 9.91 of `docs/real-ida-checks.md`: a mock that failed these would be saying something false about IDA |
     | an input the corpus does not contain | `pci_utils.py:235` (a slot inside `.text` IDA has not made code), a class whose two vftables disagree, a truncated locator | the same file's rows about damaged databases |
     | a guard a script needs and a test cannot reach | `pyclassinformer.py:210` (`__main__`), `pyclassinformer_plugin.py:11` (the `sys.path` line IDA runs on import) | nothing; they run in the two places a test cannot be |

     The table is compared the way §7's and §10's are, which is the part that
     matters more than the 60: a statement a round covers leaves it, and a new
     missed statement cannot enter it unseen.  `TestTheTestsSectionFiveNames`
     (round 218) and this command are the two halves of the same idea -- a number
     in the document is only as good as the list behind it.

     The same question was put to the surface gate, which explains 29 of its 90
     SDK-less names with the word *written* -- a record the model keeps.  The
     evidence used to be any container write anywhere under `tests/`, so a
     test's `MESSAGES.append(1)` (a local list that shares the name) stood for
     the model's `MESSAGES`.  It is a mock module's write now, or a write that
     names what it writes: `ida_kernwin.MENUS.append(...)`,
     `chooser.CURRENT[key] = ...`, `setattr(idc, "REFUSED_MEMBERS", ...)`.  All
     29 still answer, and none of them on a local.

     The figures: 2014 tests became **2035**, the section count 173 became
     **174**, and the package did not change -- only how much of it a run reaches:
     statements **5787 / 60**, branches **2328 / 111**, 98%.

175. **Every statement that no run executes says why (round 220).**  Round 219
     named the 60 (§12 of [`docs/inventory.md`](/docs/inventory.md)); a name is
     not a reason, and a line nobody had thought about looked exactly like a
     line that had been thought about and excused.

     Thirty-four of the sixty were work, not excuses.  A parser takes strings, a
     row builder takes objects, a walk takes an address -- so each of those is a
     test that asks the question the line exists for, and the list is **26**.

     | The question | Asked of | Examples |
     | --- | --- | --- |
     | what does a parser answer to a shape it does not know | `_method_from_tail`, `_class_from_rest`, `split_name`, `slot_signature`, `_paths_damaged`, `_choose`, `_candidates`, `_class_candidates` | `""`, `"?$vector@H@@UAEXXZ"`, `"Dog::"`, a chain that is not a list, two vftables that agree |
     | what does a row builder print for a number that is not zero | `_vftable_facts`, `_chd_facts`, `_end_check_text`, `_skipped_symbols_text`, `class_name_from_vftable_symbol`, `base_names_from_types`, `fallback_type_name`, `demangle_rtti_name`, `is_pure_virtual` | `1 pure`, `signature 0x1`, a flag with no record, a mangling that is only dots |
     | what does a helper answer for an object that was never built | `utils.__init__`'s neighbours | a `utils` with no dicts, an image with no `.text`, `get_offset_ptr` without `force_bitness`, `max_entries=1`, `_note_unexplored_slot` on a slot that is code |
     | what does the tool do with a column it cannot name | `collect`, `plan`, `annotate`, `comment_rtti_structures`, `comment_rtti_structures`' base descriptors | a column with no class name, a base class descriptor with no `ea` |

     The 26 that are left carry one of four words, and the table is checked both
     ways -- a line with no word is refused, and a word no line needs is refused,
     because the failure this gate is built against is a table that grows to
     explain everything:

     | The word | Lines | What it is |
     | --- | --- | --- |
     | `refusal` | **5** | IDA will not answer and the double cannot make it not answer -- a `set_cmt()` that says `False`, an `add_struc_member()` that answers no code, a symbol the double's demangler refuses, an address the double always names |
     | `input` | **15** | a database or a port file the corpus does not contain -- a slot below the first address, a data section shorter than a pointer, a virtual base, two locators that agree on one descriptor only |
     | `guard` | **4** | the four lines that run where a test cannot be: the script's `__main__`, the plugin's `sys.path`, the two actions IDA's own UI starts |
     | `second` | **2** | a check the caller has already made (`apply_document()` after `document_problem()`, a note's own dict after `utils.__init__`), kept for a caller that has not |

     `missed` prints the words and their counts, and
     `inventory_check.py missed --coverage <json>` exits 1 on either half of a
     mismatch.  A test holds the table's shape (a module of the package, one of
     the four words, a sentence longer than a word) and the command's two
     refusals (a fixture with no word, a word with no line).

     The figures: 2035 tests became **2070**, the section count 174 became
     **175**, and the package did not change -- statements **5787 / 26** (was
     60), branches **2328 / 77** (was 111), **99%**.

176. **None of the excuses held (round 221).**  Round 220 gave each unexecuted
     statement a word.  This round asked whether the word was true, and the two
     words that carried most of the table -- `refusal` (five lines) and
     `second` (two) -- were both wrong.

     **`refusal` was a claim about the double, and the double can be made to
     refuse.**  That is what every error path in this suite already does; the
     five lines were a test nobody had written:

     | The line | What the test makes the double do |
     | --- | --- |
     | `ida_compat.py:1008` | hands in a member kind the legacy backend does not write |
     | `msvc_rtti.py:461` | a demangler that answers for `??_7Dog@@6B@` |
     | `msvc_rtti.py:987` | a `func_name()` that cannot name the address at all |
     | `msvc_rtti.py:1590` | a `get_name()` that answers `None` |
     | `pci_port.py:2401` | a `func_start()` that raises |

     **`second` was dead code, and it was removed**, with a test standing where
     the argument is:

     | The line | Why it could not run |
     | --- | --- |
     | `pci_utils.py:663-664` | `cols` is filled with the column asked about three lines above, so `if not cols` is never true |
     | `pci_port.py:2870-2872` | `apply_plan()` refuses a plan only for an unreadable document, and `document_problem()` -- the gate in front of it -- is a superset of `_unreadable()` |

     The superset is a test now (`TestTheShapesTheParsersWereNeverAsked`), so
     the removal is an argument with a check behind it, and a `Why` column that
     no longer has those two words in it.

     Six more `input`s were reachable with a writable image or a hand-made
     object: a slot whose value is the bad address, a vftable in the last slot
     of the code segment, an address outside every function, two locators that
     agree on one descriptor, a virtual base, a code segment that starts at
     address 0.

     What is left is **11**: **7** `input` and **4** `guard`, and the command
     still refuses both a line with no word and a word with no line.

     The figures: 2070 tests became **2081**, the section count 175 became
     **176**, and the package is two statements smaller -- **5783 / 11** (was
     5787 / 26), **2324 / 62** branches (was 2328 / 77), **99%**.

177. **The last word was a word too, and one of the lines under it was a guard
     that could not guard (round 222).**  Round 221 emptied two of the four
     words of §12 and left `input` with seven lines, all of them described as "a
     database the corpus does not contain".  A database is bytes, and this suite
     writes bytes: the seven were asked one at a time, and six of them were a
     test nobody had written.

     | The line | The database the test writes | The test |
     | --- | --- | --- |
     | `msvc_rtti.py:1073` | a type descriptor whose name member is not in the structure's layout at all (`offsets = {}`) | the name cannot be read |
     | `msvc_rtti.py:1090` | a name that is `hello`, not `?AVDog@@` | the name demangles to nothing |
     | `msvc_rtti.py:1533` | a locator whose type descriptor has no name, so the parse reports the *other* vftable of the image | a locator that is not one |
     | `msvc_rtti.py:1926` | a range of eight bytes, one pointer and no more | `rtti_parser.parse()` says `{}` |
     | `msvc_rtti.py:1321` | a base class array whose path names a different vftable | the path is new, so nothing is compared |
     | `pci_port.py:2653` | a plan with a `hierarchy_text` comment, previewed with `dry_run=True` | the counter says `1` |

     **The seventh was not an input but dead code, and it was removed.**
     `msvc_rtti.py:1086` was `if not mangled: return`, and `mangled` is
     `data.decode(...)` where `data` came from `u.get_strlit()`.  That reader
     answers `None` for an empty string -- the model's `get_strlit()` does it in
     one place, and the empty-name test above holds it there -- so `data` is
     never `b""`, `mangled` is never `""`, and the line could not be entered.
     A guard that cannot guard is worse than an excuse: it looks like a check
     and the check is in the reader.  The comment above it says so now, and the
     suite has the test that keeps the reader's answer `None`.

178. **The unknown bucket was one lump, and one of its labels was wrong (round
     223).**  §1 counted **176** names the SDK "does not answer for", and 80 of
     them were callables with one label each: *41 names neither the Python layer
     nor a header mentions*.  A reader could not tell an invented name from a
     name the SDK has and simply does not sign; the two checks that count them
     could not agree about one name either.

     **Three names were on both sides of that disagreement.**  They are in the
     SDK's export list -- `ida_kernwin.UI_Hooks.hook` (`api_contents.brief:11034`),
     `.unhook` (`:11051`) and `chooser_row_info_vec_t.size` (`:11278`) -- so
     `surface` counted them as names the SDK has while `signatures` called them
     names nothing mentions.  `signatures` asks the export list now, the list
     `surface` already decided with, and the three are a kind of their own: the
     SDK exports the name and no header or Python file gives its signature.

     **Thirty-six more were the model's own, and nothing said so.**  Thirty-five
     are one of three rules -- a `MOCK_` knob of the tests, a name with a leading
     `_`, a member of the private class `_StdDirtree` -- and the thirty-sixth a
     sentence:
     `udt_type_data_t.append` is how the mock builds a structure, and the SDK's
     `udt_type_data_t` is a `qvector` typedef that exports `add_member()` and no
     `append` at all.  A name that is none of the four kinds now fails the check
     (`0 of them unclassified`), so the bucket cannot grow a lump again.

     **Two names the model had invented on SDK types were removed**, and they are
     the reason the bucket fell to **174**:

     | The name | What the SDK has | Why it went |
     | --- | --- | --- |
     | `ida_typeinf.udm_t.is_varmember()` | `tinfo_t::is_varmember()` (`typeinf.hpp:3651`) | a `udm_t` method that answered `False` for ever; the class it is on is not the class the SDK puts it on, and no code of the package called it |
     | `ida_nalt.refinfo_t.reftype()` | `refinfo_t.type()` (`api_contents.brief:13771`) | an accessor over `flags` that no code of the package called, under a name the SDK's `refinfo_t` does not have |

     Both were surface a reader would trust: a mock that answers is the only
     documentation a test-time reader has, and a method that answers `False` for
     ever under the wrong owner teaches the wrong API.  The `surface` row could
     not see them, because its test is whether the *word* appears in a header --
     and `is_varmember` and `reftype_t` both do.

     The figures: 273 callables in the model became **271**, the surface 616
     became **614**, the unresolved 80 became **78** and the unknown bucket 176
     became **174** with **0** of its parts unexplained.

179. **The last word was a word too: no statement is left (round 224).**  §12 of
     `docs/inventory.md` had counted the statements no run executes since round
     163 -- **181** of them -- and four rounds of asking whether a word was true
     took it to four lines under one word, `guard`: "a line that runs where a
     test cannot be".  The four were `pyclassinformer.py:210` (`main()` under
     `__main__`), `pyclassinformer_plugin.py:11` (the `script_dir` fallback) and
     the plugin's two `run()` entry points.

     **All four were reachable, and the reason they were not reached is that
     the tests stood in the wrong place.**  A test can stand where IDA stands:

     | The line | Where the test stands |
     | --- | --- |
     | `pyclassinformer.py:210` | the *file*, executed with `__name__ == "__main__"` -- which is what `idat -S"pyclassinformer/pyclassinformer.py"` does. It runs a whole analysis on a built database and the test holds the banner, the summary, `Done`, and the comment written on the type descriptor |
     | `pyclassinformer_plugin.py:11` | the layout IDA installs: `os.path.isdir` answers `False` for `<the plugin's folder>/pyclassinformer`, the module is reloaded, and `script_dir` is the folder one level up |
     | `pyclassinformer_plugin.py:1068` | the kernel's call for a 7.4 plugin: `pci_plugin_t.run(arg)` forwards to `plugin_mod.run(arg)` |
     | `pyclassinformer_plugin.py:1094` | the kernel's call for `PLUGIN_MULTI`: `pci_plugmod_t.run(arg)` calls `run_pci(icon=...)` with the module's own icon |

     The tests are in `tests/test_the_two_ways_in.py` -- the two ways the README
     gives in: the script file, and the plugin in IDA's `plugins` folder.

     **The table is empty, and the command can hold it.**  `MISSED_SHAPES` and
     `MISSED_SHAPE_TEXT` are both empty dictionaries now, and `missed` still
     refuses a shape no line needs and a line no shape explains, so an empty
     list is a result and not a state the tool assumes.

     The figures: statements **5781 / 4** became **5781 / 0** -- every one of
     them -- and branches **2322 / 55** became **2322 / 53**, so coverage still
     prints **99%** (53 half-taken branches, no statement left); 2094 tests
     became **2099**, and the section count 178 became **179**.  §1's 6, §5's
     24, §6's 8 and the unknown 174 did not move.

180. **The Python layer deprecates in a table of its own (round 230).**  The
     check of §4.29 asks the header: the `IDA_DEPRECATED` macro marks the C++
     prototype of a function that has a safer replacement.  IDAPython does not
     read that macro for everything it deprecates -- `pywraps/py_<stem>.py` and
     `python/*.py` carry a table of their own, and it is three calls:

     | The call | What it says |
     | --- | --- |
     | `x = ida_idaapi._ida_deprecated(x, "new_x")` | the *function* was renamed; calling the old name warns and dispatches |
     | `x = ida_idaapi._ida_deprecated_class(x, "new_x")` | the *class* was renamed |
     | `x = ida_idaapi._deprecated_overload(...)` | the declaration stays, but the argument type this name used to take now dispatches to the new one with a `DeprecationWarning` |

     At the pinned SDK the table is **134** names: **123** functions renamed
     (**7** of them a member of an SDK class -- `tinfo_t.set_declalign`,
     `mba_t.inline_func`, `outctx_t.gen_func_header`, ...), **5** classes and
     **6** overloads.  Round 251 put this sentence under the check it belongs
     to: the same number is written in the comment above
     `python_deprecations()` in the script, and that comment said **125** for
     the twenty-one rounds between the one that wrote it and this one, because
     its sentence is wrapped over two comment lines and a search for the phrase
     does not find it.  `sdk_check.py`'s `check_pinned_table` now reads all
     three places -- this one, the comment, and the line the `calls` check
     prints -- and `counts` refuses when they disagree.  40 of the renames are in `ida_funcs` and 36 in
     `ida_frame` alone, which is where the kernel moved its address-taking
     forms.

     **The two sources name the same functions.**  8 of the 88 called names are
     in the Python table, and they are exactly the 8 the header marks
     `IDA_DEPRECATED` -- `get_func`, `get_func_cmt`, `set_func_cmt`,
     `getn_func`, `getseg`, `getnseg`, `get_segm_by_name`, `get_segm_class` --
     so **0** names only one source knows, and the fallback analysis of §4.29
     holds for both: 8 reachable only where the replacement does not exist, 0
     reached on 9.5.  The 7 member renames are not names a call site reaches by
     `module.name`, so they are asked separately: `package_mentions` -- the
     blunt rule of §4.161 -- reads **0** of them anywhere in the package, and
     the model exposes **0** of the 5 renamed classes.

     **Why it mattered.**  A name the Python layer renamed would have passed
     every earlier check: it is declared in the header (so the header says
     nothing), it exists in the module's Python source (so the name is not
     unknown), and it takes the arguments the prototype gives it (so no call
     site is a problem).  Only the `pywraps` table says it is deprecated, and
     until round 230 nothing read that table.

     The check is `python_deprecations()` in `tools/sdk_check.py`, printed by
     `calls`; a name the table knows and the header does not is added to the
     deprecation list with the `pywraps` file and line as its citation, so it
     gets a verdict and an exit status like the rest.

181. **The remainder, in one table (round 231).**  The comparison has three
     checks that end the same way: a count, then "the rest are named, one by
     one".  `signatures` names the callables no header, Python file or wrapper
     gives a signature to; `surface` names what the model exposes and the SDK
     does not have; `constants` names the constants no header gives a number to.
     Each count was in its own summary line and each list was behind
     `--verbose`, so there was no place a reader could see *what is still
     unknown* in one glance, and no gate held the three together: 78 + 90 + 6
     was a sum nobody added up.

     `unknowns` is that sum, and it is a check like the others rather than a
     report: it gathers the three lists into one table with a kind and a reason
     per row, writes it into §13 of [`docs/inventory.md`](/docs/inventory.md)
     with `--update`, and compares the document with a fresh walk on every run.
     A name that stops being unknown leaves the table only when the table is
     rewritten, and one that becomes unknown is red until it is.

     | The group | How many | What a row is |
     | --- | --- | --- |
     | callables the SDK is silent about | **78** | a private helper of the model (its name starts with `_`), one of `MOCK_*`, a Python protocol method (`__init__`, `__int__`), or a name the SDK documents in another module |
     | names the model exposes and the SDK does not | **90** | a record the model keeps for the tests, a database class of `tests/mock_ida/`, a private name, a `MOCK_*` double, a name written by a test |
     | constants no header numbers | **6** | the model's own `KIND_*` item kinds, `MOCK_EXECUTE_RESULT`, `WAIT_CALLS` -- none of them IDA's |

     **174 rows, 0 without a reason.**  A row is not a defect: what makes a
     name safe is that it is *listed*, with the reason it is not the SDK's, and
     that the list is a command's rather than a paragraph's.  The table's own
     "where" column spells the line out in words (`ida_bytes.py line 47`) on
     purpose: a colon and a number there would be a *citation*, and 174
     generated rows must not pass themselves off as 174 claims somebody made by
     hand.

     Two things the check refuses.  A row the document has and the walk does
     not is red (the table cannot keep a name the tree has lost), and a row the
     walk has and the document does not is red (a new unknown cannot be
     invisible).  The `unknowns:` line is in the block of §1 like the other
     checks' lines, and the table's figures are quoted in its prose row, so the
     three lists and the one sum cannot say different things.

182. **A block of bytes can be `None`, and that is the scan's fallback (round
     232).**  The parse of a section reads its pointer slots a block at a time;
     the block is `ida_bytes.get_bytes(ea, size)`, whose Python answer is *"the
     bytes (as bytes object), or None in case of failure"*
     (`src/plugins/idapython/apidoc/ida_bytes.py:146-155`, `gmb_flags` defaulting
     to `GMB_READALL`).  The C++ call behind it returns a *count* and `-1` when
     the user cancels (`bytes.hpp:687-703`), so a range the database cannot hand
     back whole -- a gap, an unloaded byte, the end of a segment -- is a `None`
     and not a short string.

     That is why the scan treats `None` as "read this block one slot at a time"
     rather than as "there is nothing here": the two answers are different, and
     only the second would lose a vftable.  Both paths are driven by
     `test_rtti.py` `test_a_block_the_database_refuses_is_read_slot_by_slot`
     and `test_a_block_is_the_pointer_of_every_slot_in_it`, and the block read
     is a command (`test_the_scan_asks_the_database_for_blocks_not_slots`),
     not a claim.

183. **A data reference to a vftable is `dr_O`, and the SDK says its meaning
     is the IDP's (round 234).**  `ida_xref.dref_t` names the data reference
     types: `dr_O` -- *"Offset -- The reference uses 'offset' of data rather than
     its value OR The reference appeared because the \"OFFSET\" flag of
     instruction is set. The meaning of this type is IDP dependent."*
     (`xref.hpp:70`) -- then `dr_W` *"Write access"* (`:77`) and `dr_R`
     *"Read access"* (`:78`).  `XREF_DATA` asks for those types and no other kind
     of xref (`xref.hpp:209-213`), and `idautils.XrefsTo(ea, flags)` hands each
     one back as an `Xref` whose `type` is the `dr_` value
     (`src/plugins/idapython/python/idautils.py:156-170`).

     A constructor's store of a vftable address -- `mov [rcx], offset ??_7Dog` --
     is an *offset* operand of the instruction, so the reference is `dr_O` and
     not `dr_W`: `dr_W` would mean the vftable's own bytes were written.  A
     function that only takes the address (`lea rax, ??_7Dog`) uses the same kind
     of operand, and the SDK declines to promise that every IDP spells the two
     the same way.  That is why `pci_utils.utils.get_data_refs_to()`
     (`pci_utils.py:607-614`) asks for the addresses and not for their types, and
     why every name and comment the plugin writes for such a function says
     *possible*: telling a store from a load needs the instruction decoded
     (`ida_ua.decode_insn()`), which this tool does not do -- and the offline
     model has no decoder that could be run against it.  What the type *can* say
     is whether the reference comes from code or from data, which is the
     distinction the annotation already makes (`pci_annotate.in_a_function()`).

## 5. The message channel (`print`)

The plugin writes every warning and note with `print()`. That is a deliberate
choice, and the SDK says it is the right one:

| Plugin | 9.5 evidence | Verdict |
| --- | --- | --- |
| `print("[PyClassInformer] ...")` reaches the Output window | `src/plugins/idapython/python/init.py:77-92` — `class IDAPythonStdOut` whose `write()` is `ida_kernwin.msg(text)`; `:123-126` — `if IDAPYTHON_OWNING_INTERPRETER: sys.stdout = sys.stderr = IDAPythonStdOut()` | ✅ in the GUI and in `idat -S` (IDAPython owns the interpreter there) |
| ... and it is saved to a log file | `ida_kernwin.msg()` "Output a formatted string to the output window \[analog of printf()\]. Everything appearing on the output window may be written to a text file. For this the user should define the following environment variable: set IDALOG=idalog.txt" — kernwin.hpp:7751-7759 | ✅ a user can keep the notes of a run |
| The channel can be unavailable | `is_msg_inited()` "Can we use msg() functions?" — kernwin.hpp:5353 | ⚠️ only in a hosted interpreter (idalib), where `sys.stdout` is *not* redirected and `print` goes to the process stdout — which is what a headless script wants anyway |

`ida_kernwin.msg()` would be the C-level call; going through `print` gives the
same window, a newline per message, and no `printf` format-string risk for the
class names (which come from the file under analysis).

**An exception is a sentence too** (round 98). The calls that write the port
answer a *return value* and say nothing about raising: `set_name()` documents
the two return values (name.hpp:48-49), `get_func_flags()` "flags" and 0 for no
chunk (funcs.hpp:884), `set_func_flags()` `\return success` (:915), and
`add_func()`/`get_func_start()` the same shape. An exception is therefore an
answer the headers do not describe, and it must not become a traceback in the
middle of a run: each of those calls in `pci_port` is wrapped, the slot is
counted under its own word (`raised an exception`, which is not `refused by
IDA` -- that one is an answered `False`), and one line names the call, the
exception and the address -- through the same `print` channel as every other
warning, so the run still ends with its summary.

Round 99 finished the sweep, and the rest of it was not in the writing loop:
the *save* side reads a slot's comment with `get_func_start()` and
`get_func_cmt_ea()` (funcs.hpp:958), `plan()` asks `ida_name.is_ident()`
(name.hpp:233) before it will accept a name, and both dialogs start with
`ask_file()` (apidoc/ida_kernwin.py:236-246). Each of those answered only for
its return value. A comment that cannot be read now does not travel (the save
says how many it dropped), a name whose characters cannot be checked is
written without `SN_NOCHECK` -- so the database still refuses what it will not
keep, and the refusal is counted -- and a dialog that cannot open says
`nothing was done`. `tests/test_port.py` sweeps every public callable of the
harness's SDK modules through all three entries, so the handler list cannot
fall behind the code again.

## 6. The names a PDB gives, and the characters a name may have

Round 58 made the port carry the *string* a database holds -- mangled
(`?speak@Dog@@UEAAXXZ`) or demangled (`Dog::speak`) -- and round 60 asked the
header what "a name" is:

| Question | 9.5 answer | What the plugin does |
| --- | --- | --- |
| What happens to a name with a character `ida.cfg` does not accept? | `SN_NOCHECK` "Replace invalid characters silently … will be replaced by '_'" — name.hpp:57, `SUBSTCHAR '_'` pro.h:5223 | never writes such a name: `ida_name.is_ident()` is asked first (name.hpp:233) |
| How long may a name be? | `MAXNAMELEN 512` — name.hpp:26 | every name written is a method name of a C++ class, far below it |
| Does a mangled name belong to the names a database keeps? | `is_ident()` accepts `NameChars` **and** `MangleChars`; the mangling characters (`?`, `@`, `$`) are what a PDB name is made of | yes for the names tested (`?speak@Dog@@UEAAXXZ`, `?f@Dog@@QEAAXPEAVDog@@@Z`, `Outer::Inner::speak`); the tests hold the model to it |
| Is a *composed* name held to the same rule? | the same rule, but the tool composes only plain ASCII names (`Puppy::speak`) | stricter on purpose: `Vector<int>::speak` would be kept by IDA, and the tool still refuses to build one (a template name it cannot verify) |

## 7. What still needs a real IDA

* that `ida_pro.IDA_SDK_VERSION` is really `950` in a shipping 9.5 (the SDK says
  so; the export list says so; only an installed IDA proves it);
* that `add_struc_member(…, 0, 4, -1, 0, REF_OFF32)` really produces an
  "offset" member whose base is 0 on IDA 8.x, where that function is the C
  implementation rather than the 9.x Python wrapper;
* that the kernel fills in the `udm_t` that `find_udm()` was given (the plugin no
  longer depends on it, but it is worth knowing);
* that IDA stores `udm_t.repr` across a save/load of the database (the type
  library serialises it — `TA_VALUE_REPR`, typeinf.hpp:678);
* that IDA 9.3's `get_chooser_rows(GCRF_ALL)` crash still exists (the workaround
  in `get_func_colors.py` is harmless either way);
* that a *writing* call of the port raises at all: `set_name()`, `get_name()`,
  `get_func_flags()`, `set_func_flags()`, `add_func()` and `get_func_start()`
  document answers, not exceptions (name.hpp:48-49, funcs.hpp:884/915), so the
  test that makes one raise with `RuntimeError` is the model, and a real IDA
  that raises somewhere else is row 9.64;
* what a `get_chooser_rows()` that answers `False` leaves in the vector it was
  given -- the plugin now discards it (round 100), but whether the kernel
  clears it, keeps the previous call's rows or leaves garbage is written down
  nowhere, and that is what the argument for reading the answer was missing;
* whether `get_chooser_rows()` **appends** to the vector it is given or replaces
  its contents (kernwin.hpp:7458-7466 says "one entry per returned row" and
  nothing about the old contents). The plugin calls it twice with the same
  vector -- row 0 first, `GCRF_ALL` second -- and matches rows by address, so a
  duplicate row cannot change its answer; but the difference would show up in a
  test that counted rows, and the model replaces (§4.28);
* that a default `ida.cfg` accepts the characters of a mangled name -- the port
  now asks `ida_name.is_ident()` before it writes, and a database whose
  `MangleChars` lacked `?` or `@` would refuse to take PDB names (that is the
  honest answer of *that* database, but it is worth knowing which one it is);
* that `set_func_flags()` sticks the way `func_t.flags |= …` used to (the header
  promises it; only an installed IDA shows it in the Functions window);
* what `is_ident()` says about the *composed* names (`Puppy::speak`,
  `?speak@Puppy@@UEAAXXZ`) in a real database -- the model says yes for both;
* that `get_segment_info()` really leaves the name and the class empty without
  `GSI_NAME`/`GSI_SCLASS` (the header says so and the model follows it, but the
  plugin's "is this a CODE segment" test would answer "no" for every segment if
  it did not) -- and that the flags are accepted together with `GSI_UPDATED`
  set by the kernel rather than by the caller;
* that `get_segment_ea_by_name()` returns `BADADDR` for a name no segment has
  (the header promises it; the model does the same, so a real database can only
  confirm it);
* that `set_func_cmt_ea()` refuses an address that is not in a function (the
  header says "any address in a function chunk" but does not spell out the
  failure; the model answers `False`, the plugin never relies on it because it
  looks the function up first);
* whether a real IDA hands a name back after `unregister_action()` on an action
  that a *previous copy* of this plugin registered (row 9.71) -- the round-104
  retry rests on it, and the model says yes because that is what the header's
  "``\\return`` success" implies and nothing else is documented;
* whether a real IDA collects the previous plugin object the way the model says
  (row 9.70): the round-103 fix rests on `__del__` of the old plugmod running
  *after* the new `init()`, which is what Python does -- but IDA also drives
  `term()` itself, and which of the two arrives first on a real reload is
  something only a reload can tell.  `report_menu_entries()` is the line to
  paste afterwards;
* what makes a real IDA refuse the RTTI structures (row 9.69): the header says
  only "success" for `del_items()`, `create_data()` and `apply_tinfo()`
  (bytes.hpp:811/1612, typeinf.hpp:2793), so which of the three a real database
  fails on -- an item that will not be un-defined, a type ID whose type is gone
  after a database rebuild, a range that crosses a segment end -- is the thing
  the plugin now prints and a real run has to tell us.  The three answers are
  also the reason the line is worth printing: the *parse* is unaffected, so
  nothing else would show it;
* whether `auto_wait()` really answers ``False`` on a Ctrl-Break *during a
  plugin run* (auto.hpp:234-238 says "if the user clicked cancel"; the model
  has to be told with a stub, so what it answers in the middle of a scan is a
  guess) -- and what a run that goes on after it finds: fewer classes, damaged
  RTTI, or the same answer late.  Row 9.67 is the measurement;
* what `set_dock_pos()` refuses in a real IDA (kernwin.hpp:5493 says only
  "success"): a headless run, a widget ID that is not there yet, a destination
  that does not exist.  The plugin now says which of its two steps was refused,
  so a real run tells you which one -- row 9.68;
* that a 9.5 chooser built with `CH_HAS_DIRTREE` (`0x02000000`, the
  `OBSOLETE_` bit) really shows the class tree -- the Python shim re-exports
  the name, the header calls the bit deprecated, and only an installed IDA
  shows whether the tree appears.
* what a real IDA does with a plugin whose `init()` raised (row 9.81): whether it
  stays in *Edit > Plugins*, whether `term()` is called afterwards, and whether
  the entries the failed load registered are left in the menu.  Nothing in the
  SDK or in the Python layer describes it, and the plugin now leaves a record a
  session can use whatever the answer is -- `the_load_stopped()` sets the owner
  back to `None`, stops the watch and keeps the plugin object reachable -- but
  which of the three a real 9.5 does is what the row records;
* that `choose.Refresh()` re-draws a chooser whose `OnGetSize()` now answers a
  smaller number, and that the call does not fight the widget's own refresh
  (row 9.80).  The SDK says only "Causes the refresh callback to trigger"
  (`py_kernwin_choose.py:232`), and this chooser has no `OnRefresh()` -- the
  list of a chooser's own actions is "Insert, Delete, Edit, Refresh"
  (`py_kernwin_choose.py:137`), which is where the call comes from.  The
  round-127 filter hides rows and calls it once per toggle; whether a real
  window shows the shorter list, keeps the scroll position, or needs a second
  call, the model cannot say.
* that the C++ prototype of a name the Python layer does not document is the
  prototype the binding wraps: the two layers give the same shape for 31 of the
  75 names both describe, so the 130 call sites §4.76 compares are checked for
  the *count* of arguments against the header's numbers and not the binding's,
  and a keyword argument is not checked at all.  A real 9.5 that refuses one of
  those calls would be the measurement; nothing here can stand in for it.

### The lines the offline suite never runs

Measured every round with

    python3 -m coverage run --branch \
        --source=pyclassinformer,pyclassinformer_plugin \
        -m unittest discover -s tests
    python3 -m coverage report

and written down in §7 of [`docs/inventory.md`](/docs/inventory.md) -- that table
is the one place the statements, branches and test count live, so this paragraph
does not repeat them and cannot fall behind them (round 174: the paragraph it
replaces still claimed the round-165 figures, "5813 statements", "169 ... never
taken" and a test count three rounds old).
The sentences the plugin prints are each on the list of §5 whether they are
quoted whole or explained, so a sentence is not what the number is missing.  What
is missing falls in four groups:

* **what only a database answers.** The struct and type writes need a real
  kernel: `ida_compat.py:1045` takes `tinfo_t.create_udt()` at its word when a
  real type system refuses the type, and nothing in the model can make one
  refuse.  The model answers the calls it has, not the ones it does not, so
  these lines are the ones a real 9.5 would run first.
* **what only a window answers.** A chooser's `OnClose()`
  (`pci_chooser.py:410`), a menu's title
  (`qtutils.py:156`), and the tree's `OnInsertLine`,
  `OnDeleteLine` and `OnEditLine` (`mc_tree.py:483`, `:486`, `:494`) are called
  by Qt or by IDA's own tree, not by the suite.
* **what only a plugin load answers.** The load IDA itself performs --
  `init()`, then `finish_the_load()`, then the watch ticking until the entries
  are there -- is row 9.81; nothing in the suite is IDA calling.  Round 165
  took the six handlers *inside* that load out of this group by making their
  call raise in a test, so what is missing there now is the load and not the
  handlers (item 101).
* **handlers whose failure the model cannot make.** **0** `except` bodies are
  still never entered (6 before round 208, none of them silent; 7 and 1 before
  round 184, 10 and 4
  before round 170, 15 and 9
  before round 169, 81 when
  round 157 began -- the round 158 text said 45 and 93, neither of which the
  walk reproduces; the definition is the one below).  Round 208 closed the last
  six, and it closed them two different ways: four were dead code -- the
  `try: ModuleNotFoundError / except NameError: ModuleNotFoundError =
  ImportError` line that four modules carried for Python 2, a Python this
  plugin cannot run on (`README`: "Python 3.x"), and one that never arrived
  without the other (`ModuleNotFoundError` is 3.6) -- so they were deleted,
  which is what round 169 did to the `decode()` handler; and two are the
  `Plugin_t` fallbacks for IDA 7.4 (`PLUGIN_DRAW`, `object`), which are real
  code the model cannot reach because the model *is* a 9.5, so a test takes
  the two names away from `ida_idaapi` and loads the plugin file again.  Round 169 closed five of
  them: two by importing `method_classifier` without `ida_dirtree` (IDA 7.4/7.5)
  and without `dirtree_t.find_entry()` (7.6), two by making a teardown step and
  `free_custom_icon()` raise, and one by deleting it -- the `try` around
  `data.decode("utf-8", "replace")` guarded a call that cannot fail.  The count is a walk, not an impression: every
  `except` in `pyclassinformer/*.py` and `pyclassinformer_plugin.py` whose
  body's first line is in the coverage data of the run above.  The silent ones
  are also on the list of `tests/test_silent_handlers.py` with a category --
  since round 165 that walk reads `pyclassinformer_plugin.py` too, which is
  where six of the nine are -- so a handler that stops being silent cannot
  quietly leave the count; what closes one is making the mock raise in the
  single place that handler guards.

Rounds 157 to 161 closed 60 of them by making the failure each is for: measured
as above, the count fell from 81 to 21.  Round
157 took nine: the three ways `set_func_comment()` refuses
(`pci_annotate.py:271`, `:256`, `:262`), the three of
`set_type_comment()` (`:305`, `:319`, `:329`), and the name fallbacks --
`hierarchy_summary()` and `hierarchy_order()` (`pci_report.py:205`, `:228`),
`subobject_name()` and `hierarchy_names()` (`pci_annotate.py:169`, `:128`),
`base_names()` (`pci_port.py:860`) and `get_moff_by_name()` (`pci_utils.py:627`).

Round 158 took the rest of what a `raise` can reach: the string and byte reads of
`get_strlit()` (`pci_utils.py:530`, `:561`), the offset fallback of
`get_col_offs_by_cols()` (`:691`), the grouping of `get_cols_by_col()`
(`:649`, `:661`), the type system behind `base_names_from_types()`
(`msvc_rtti.py:410`, `:442`), `rva()`, `demangle_rtti_name()`, `func_name()`,
`class_name_from_vftable_symbol()`, `symbol_vftables()` and `in_ranges()`
(`msvc_rtti.py:167`, `:931`, `:978`, `:458`, `:875`, `:897`), the annotation's
own walks (`pci_annotate.py:446`, `:448`, `:478`), the port's comment write
(`pci_port.py:2106`), the list's export entry (`pci_chooser.py:137`), the menu
walk (`qtutils.py:156`), the colours (`get_func_colors.py:148`, `:150`, `:159`,
`:163`), the per-database context (`pci_utils.py:426`) and the version and module
probes of the compatibility layer (`ida_compat.py:155`, `:188`).

Round 159 took the questions the model *answers* instead of failing:
`_type_exists()` (`ida_compat.py:1094`), the two reads of
`_existing_struct_matches()` (`:1114`, `:1125`), the three behind
`get_struct_tid()` (`:1345`, `:1351`, `:1359`), the key `RTTIStruc.ensure_registered()` caches on
(`msvc_rtti.py:1026`) and the hierarchy descriptor's own read (`:1120`).  Only
the last one behaves differently: the descriptor now records why it could not be
read, so the warning says `could not be read (OSError: ...)` where it used to
say `ignored (unknown reason)`.  The legacy backend's two refusals
(`ida_compat.py:958`, `:970`) were entered in the same pass.

Round 160 took the type system's own second chances, all of them in
`ida_compat.py`: the two-argument `set_named_type()` of IDA 7.x (`:1005`) and
the two answers that follow when it refuses (`:1009`, `:1011`), the value
representation that cannot be built (`:392`, so the member keeps its type and
loses only the representation), the member type IDA will not take (`:404`), the
named-type lookup that can still answer through a type id
(`:263`, `_tinfo_by_name()`), and a base class member whose flags raise
(`:327`, `base_class_names()`, whose other members are still read).  None of
the seven needed a change in the code: the round is the seven tests that hold
the answers where they are, which is what a handler that was never run cannot
say for itself.

Round 161 took the last ones the model can still reach: the menu the teardown
deletes (`ida_compat.py:655`) and the detach/attach pair that puts an entry back
into a menu (`:834`, `:839`), the four attribute copies of `copy_udm()`
(`pci_utils.py:134`, `:145`), and the parser's own three -- the member-type pass
of `prepare()` (`msvc_rtti.py:1854`), the offsets `parse()` asks a locator for
(`:1942`) and the typed addresses `reapply_structs()` asks the database for
(`:2014`).  None of them changed a line of the plugin either; what changed is
that the fallback each one chooses is now a test, including the one that is
invisible on a binary without virtual inheritance (the locator's own offset
handed to the array).

Round 165 took six of the fifteen, and it is the round that found *why* the
count was stuck: five of the six handlers it closed are in
`pyclassinformer_plugin.py`, and the list of silent handlers did not read that
file at all.  The six: the icon file (`_load_icon()`, which now says which file
it wanted), the timer of a previous load (`_stop_the_watch()`), the record of
`create_menu()`'s answer that the report quotes (`make_the_menu()`), the hook
that enables the toolbar (`attach_to_menu_and_toolbar()`), the icon update
(``register_icon.updated_actions()``, said once per session through a
`SaidOnce`, because that hook fires on every update) and the module-level hook
that gives the entry its icon.  Each test makes the one call the handler guards
raise -- `load_custom_icon()`, the watch's `stop()`, `setattr` on `ida_kernwin`,
`qtutils.enable_toolbar_t`, `update_action_icon()`, `UI_Hooks.hook()` -- and
asserts the sentence, which is the only way a handler that cannot fail in the
model gets a line that a reader can check.

What is left in that group is not reachable from the model at all: the three
`qtutils._menus` handlers that need a real Qt, the two `__init__` reads of the
type descriptor and the locator (`msvc_rtti.py:1108`, `:1518`), whose guarded
calls cannot raise in the model at all, and the teardown's own two
(`pyclassinformer_plugin.py:1148`, the per-step guard, and `:1153`, the icon it
frees), which stay silent on purpose: the UI may already be gone, and nothing
the user can see is missing.  Round 208 took the two families this paragraph
used to name first out of it: the Python-2 shims are gone (they were the only
handlers of the run that no test entered -- see §4's fourth bullet), and the
two 7.4 fallbacks of `pyclassinformer_plugin.py` are entered by a test that
loads the file against a mock without `PLUGIN_MULTI` and `plugmod_t`.

Re-measuring is the only maintenance this paragraph needs: the numbers above are
what the run printed, and a later round that closes a line changes them.
