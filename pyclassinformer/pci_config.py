import json
import os

try:
    ModuleNotFoundError
except NameError:
    ModuleNotFoundError = ImportError

#: The order of the options: the form, the saved file and the README's table
#: all read this one tuple, so an option cannot be added to one of them and
#: forgotten in the others (``tests/test_utils.TestOptions`` compares it with
#: the constructor and with the form).
OPTIONS = ("alldata", "rtti", "summary", "verbose", "exana", "mvvm", "mvcd",
           "rnvm", "rncd", "annotate", "pdbsyms", "export_report", "remember")

#: The file the answers of the last dialog are remembered in, next to this
#: module: no registry key, no database, and a user can read -- or delete -- it.
PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "pci_options.json")

#: what the file says it is, so a port file or a report is never read as options
KIND = "pyclassinformer-options"
FORMAT_VERSION = 1


class pci_config(object):
    """The options of a run; every class attribute is also the default of
    :meth:`__init__` (the options form shows the same values)."""

    alldata = False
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
                 annotate=True, pdbsyms=True, remember=True):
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


def saved(path=None):
    """The options of the last run, or ``None`` when there are none.

    The answers of the dialog are written next to this module by
    :func:`save` and read back here, so a run does not start by re-ticking the
    same twelve boxes.  A file that cannot be used is not fatal -- the defaults
    are the safe answer -- but it is *said*, once, because a dialog that
    silently forgets is worse than one that admits it forgot.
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
    elif not isinstance(document.get("options"), dict):
        reason = "it holds no options"
    else:
        reason = ""
    if reason:
        print("[PyClassInformer] Warning: the saved options in %s could not be "
              "used (%s), so the defaults are used." % (path, reason))
        return None
    config = pci_config()
    for name, value in document["options"].items():
        # only what this version knows, and only as the type it has: a key
        # written by a later version is ignored instead of refused
        if name in OPTIONS and isinstance(value, bool):
            setattr(config, name, value)
    return config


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
