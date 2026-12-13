import json
import os

#: The order of the options: the form, the saved file and the README's table
#: all read this one tuple, so an option cannot be added to one of them and
#: forgotten in the others (``tests/test_utils.TestOptions`` compares it with
#: the constructor and with the form).
OPTIONS = ("alldata", "report_only", "rtti", "summary", "verbose", "exana",
           "mvvm", "mvcd", "rnvm", "rncd", "annotate", "pdbsyms",
           "export_report", "remember")

#: The options that write to the database: a name, a comment, a folder.  The
#: ``report_only`` option is the whole of these five turned off, and the form
#: disables exactly these five -- one tuple, so the option, the dialog and the
#: documentation cannot drift apart (round 126).
WRITES = ("annotate", "rnvm", "rncd", "mvvm", "mvcd")

#: The file the answers of the last dialog are remembered in, next to this
#: module: no registry key, no database, and a user can read -- or delete -- it.
PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "pci_options.json")

#: what the file says it is, so a port file or a report is never read as options
KIND = "pyclassinformer-options"
FORMAT_VERSION = 1

#: Where the plugin remembers the folder it last exported a report to, next to
#: this module like ``PATH``.  A separate file on purpose: it is written
#: whenever an export succeeds, while ``PATH`` is written only when the user
#: asked for it, and one file with two lifetimes is one file that loses one of
#: them (round 125).
EXPORT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "pci_export.json")

#: what that file says it is: the marker of an *export* record, not of options
EXPORT_KIND = "pyclassinformer-export"
EXPORT_VERSION = 1

#: the warnings already printed, so a session that exports six reports into a
#: read-only folder says each thing once instead of six times (round 125)
_WARNED = set()


def is_a_version(value):
    """Is ``value`` a version number, and not a flag that merely equals one?

    ``True`` is an ``int`` in Python and equals 1, so ``"format_version": true``
    passes a plain ``isinstance()`` check and says version 1 -- the same trap
    round 180 found in the port file's version check.  A version is a version,
    a flag is not.
    """
    return isinstance(value, int) and not isinstance(value, bool)


def version_problem(document, expected):
    """Why the version of this file cannot be read here (``""`` when it can).

    Both files this module writes declare a version and neither reader looked
    at it: a ``pci_options.json`` written by a newer plugin -- two machines, one
    plugin folder, one of them updated -- was applied to this version's options
    as if the names still meant the same thing (round 183).  A newer version is
    refused, like the port file's, and so is an older one: there is only one,
    and a file that does not say which it is cannot be applied at all.
    """
    version = document.get("format_version")
    if not is_a_version(version):
        return "it has no format_version"
    if version != expected:
        return "it is format_version {}, and this plugin reads {}".format(
            version, expected)
    return ""


def _said_once(key):
    """True the first time ``key`` is asked for in this session."""
    if key in _WARNED:
        return False
    _WARNED.add(key)
    return True


class pci_config(object):
    """The options of a run; every class attribute is also the default of
    :meth:`__init__` (the options form shows the same values)."""

    alldata = False
    report_only = False   # do not change the database: the five WRITES are off
    rtti = True
    exana = True
    mvvm = True
    mvcd = True
    rnvm = True
    rncd = True
    dirtree = True

    #: new in this version
    summary = True        # print a summary of the parsed RTTI data
    verbose = False       # list virtual methods / vftable referrers in the Output window
    export_report = False # export a JSON report after parsing
    annotate = True       # comment the vftables, ctors/dtors and RTTI structures
    pdbsyms = True        # add vftables that only a symbol names (a PDB)

    #: new in this version: remember the answers of the dialog for the next run
    #: (see :func:`saved` and :func:`save`)
    remember = True

    def __init__(self, alldata=False, rtti=True, exana=True, mvvm=True, mvcd=True,
                 rnvm=True, rncd=True, summary=True, verbose=False, export_report=False,
                 annotate=True, pdbsyms=True, remember=True, report_only=False):
        #: the new option is last so that a call written before this round --
        #: ``pci_config(True, False)`` -- still means what it meant
        self.alldata = alldata
        self.rtti = rtti
        self.exana = exana
        self.mvvm = mvvm
        self.mvcd = mvcd
        self.rnvm = rnvm
        self.rncd = rncd
        self.summary = summary
        self.verbose = verbose
        self.export_report = export_report
        self.annotate = annotate
        self.pdbsyms = pdbsyms
        self.remember = remember
        self.report_only = report_only
        if self.report_only:
            # "report only" is exactly this and nothing else: the five options
            # that write are off, so a script that asks for it cannot change the
            # database by also passing annotate=True.  The form shows the same
            # plan, which is why it can be checked before the run (round 126).
            for _name in WRITES:
                setattr(self, _name, False)
        self.check_dirtree()

    def check_dirtree(self):
        try:
            import ida_dirtree
            ida_dirtree.dirtree_t.find_entry
        # for IDA 7.x
        except (ModuleNotFoundError, AttributeError) as e:
            # IDA 7.4/7.5/7.6 have no (or no complete) ida_dirtree API
            print("[PyClassInformer] Note: ida_dirtree is not available (%s); "
                  "folder based analysis is disabled." % e)
            self.exana = False
            self.mvvm = False
            self.mvcd = False
            self.dirtree = False


def _say_options_not_read(path, keys):
    """One line for the option names this version does not read (round 244).

    A key of a later version is still ignored rather than refused -- a newer
    plugin's file must not stop an older one from starting, which is what the
    README promises -- but it is no longer ignored *in silence*: a misspelled
    ``report_only`` is the option that makes a run read-only, and a file that
    says it while the plugin does not read it is a run that writes.
    """
    if not keys:
        return
    one = len(keys) == 1
    print("[PyClassInformer] Warning: the saved options in {} have {} this "
          "version does not read ({}), so {} not applied; the options are {}."
          .format(path, "a key" if one else "keys",
                  ", ".join(repr(key) for key in keys),
                  "it is" if one else "they are", ", ".join(OPTIONS)))


def _say_not_a_flag(path, name, value):
    """One line for an option whose saved value is not true or false.

    ``json`` reads ``true`` and ``false`` and nothing else, so ``"report_only":
    "yes"`` -- what a person writes who is editing the file by hand -- used to be
    dropped in silence, and the default of ``report_only`` is *off*: the file
    said "read only" and the run wrote.  The line names the value and what is
    used instead, which is the whole of what the plugin knows (round 244).
    """
    print("[PyClassInformer] Warning: the saved options in {} give {} the value "
          "{!r}, which is not true or false, so the default is used: {} is {}."
          .format(path, repr(name), value, name,
                  "on" if getattr(pci_config, name, False) else "off"))


def saved(path=None):
    """The options of the last run, or ``None`` when there are none.

    The answers of the dialog are written next to this module by
    :func:`save` and read back here, so a run does not start by re-ticking the
    same thirteen boxes and choosing the search area again.  A file that cannot
    be used is not fatal -- the defaults are the safe answer -- but it is
    *said*, once, because a dialog that silently forgets is worse than one that
    admits it forgot.

    The answers are handed to the constructor, not set on a blank config, so a
    file cannot say what the API refuses: a file with ``report_only`` and
    ``annotate`` on is the read-only run the option means, not a run that
    writes (round 153).
    """
    path = path or PATH
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError:
        # the first run of this version: no file, and nothing to say about it
        return None
    except (OSError, ValueError) as e:
        print("[PyClassInformer] Warning: the saved options in %s could not be "
              "used (%s), so the defaults are used." % (path, e))
        return None
    if not isinstance(document, dict) or document.get("format") != KIND:
        reason = "it is not a file of saved options"
    else:
        reason = version_problem(document, FORMAT_VERSION)
        if not reason and not isinstance(document.get("options"), dict):
            reason = "it holds no options"
    if reason:
        print("[PyClassInformer] Warning: the saved options in %s could not be "
              "used (%s), so the defaults are used." % (path, reason))
        return None
    values = {}
    unknown = []
    not_a_flag = []
    for name, value in document["options"].items():
        # only what this version knows, and only as the type it has: a key
        # written by a later version is ignored instead of refused -- and said,
        # because an option the file names and nothing applies is a setting the
        # analyst believes in (round 244)
        if name not in OPTIONS:
            unknown.append(name)
        elif not isinstance(value, bool):
            not_a_flag.append(name)
        else:
            values[name] = value
    _say_options_not_read(path, unknown)
    for name in not_a_flag:
        _say_not_a_flag(path, name, document["options"][name])
    return pci_config(**values)


def save(config, path=None):
    """Write the answers of ``config``; ``path`` when written, ``""`` when not.

    The same shape as a port file -- a marker, a version, the payload -- so a
    reader can tell a file of options from anything else this plugin writes.
    """
    path = path or PATH
    document = {"format": KIND,
                "format_version": FORMAT_VERSION,
                "options": {name: bool(getattr(config, name, False))
                            for name in OPTIONS}}
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.write("\n")
    except OSError as e:
        print("[PyClassInformer] Warning: the options could not be saved to %s "
              "(%s), so the next run starts with the defaults." % (path, e))
        return ""
    return path


def export_dir(path=None):
    """The folder of the last export, or ``""`` when it is not known.

    The export dialog takes a *file name* and opens somewhere; a second export
    then has to be navigated to the same folder again.  The folder of the last
    export is remembered here and the dialog starts there.  A missing file is
    the normal state of a first run and says nothing; a file that cannot be
    used is said once, and then the dialog starts where IDA puts it, which is
    what it did before this round.
    """
    path = path or EXPORT_PATH
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError:
        return ""
    except (OSError, ValueError) as e:
        if _said_once(("read", path)):
            print("[PyClassInformer] Warning: the last export folder in %s "
                  "could not be read (%s), so the export dialog starts where "
                  "IDA puts it." % (path, e))
        return ""
    if not isinstance(document, dict) or document.get("format") != EXPORT_KIND:
        reason = "it is not a file of an export folder"
    else:
        reason = version_problem(document, EXPORT_VERSION)
        if not reason and not isinstance(document.get("last_dir"), str):
            reason = "it holds no folder"
    if reason:
        if _said_once(("read", path)):
            print("[PyClassInformer] Warning: the last export folder in %s "
                  "could not be read (%s), so the export dialog starts where "
                  "IDA puts it." % (path, reason))
        return ""
    folder = document["last_dir"]
    # a folder that is gone is not a damaged file: the record is right and the
    # disk changed, so this is silent and the dialog behaves as it always did
    return folder if os.path.isdir(folder) else ""


def remember_export(file_path, path=None):
    """Remember the folder ``file_path`` is in; the folder, or ``""`` on failure.

    Called after an export that succeeded, so the next dialog starts here.  A
    bare file name is the folder the script ran in -- that *is* where the report
    went -- and a folder that cannot be written is one warning: neither is a
    reason for the export itself, which has already happened, to look like it
    failed.
    """
    folder = os.path.dirname(os.path.abspath(file_path)) if file_path else ""
    if not folder:
        return ""
    path = path or EXPORT_PATH
    document = {"format": EXPORT_KIND,
                "format_version": EXPORT_VERSION,
                "last_dir": folder}
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.write("\n")
    except OSError as e:
        if _said_once(("write", path)):
            print("[PyClassInformer] Warning: the last export folder could not "
                  "be saved to %s (%s), so the export dialog starts where IDA "
                  "puts it." % (path, e))
        return ""
    return folder
