import ida_idaapi
import ida_kernwin

ida_idaapi.require("pyclassinformer.pci_config")
import pyclassinformer.pci_config as pci_config


# --------------------------------------------------------------------------
class pci_form_t(ida_kernwin.Form):

    def __init__(self, dirtree=True, defaults=None):
        """``defaults``: the answers of the last run (``pci_config.saved()``)."""
        F = ida_kernwin.Form
        F.__init__(
            self,
            r"""PyClassInformer Options

{FormChangeCb}

<##Search area##Only .rdata section:{rdata}> <##All data sections:{alldata}>{search_area}>

<##Actions##Report only, do not change the database (no name, comment or folder):{report_only}>
<##Display RTTI parsed results on the Output window:{rtti}>
<##Print a summary of the parsed RTTI data:{summary}>
<##Also list virtual methods and vftable referrers in the Output window (verbose):{verbose}>
<##Display extra analysis result (IDA 7.7 or later):{exana}>
<##Create folders for classes and move virtual methods to them in Functions and Names subviews (IDA 7.7 or later):{mvvm}>
<##Move functions refer vftables to "possible ctors or dtors" folder under each class folder in Functions and Names subviews (IDA 7.7 or later):{mvcd}>
<##Rename virtual methods:{rnvm}>
<##Rename possible constructors and destructors:{rncd}>
<##Add comments to the vftable, the ctors/dtors (visible in the pseudocode) and the RTTI structures:{annotate}>
<##Also add vftables that only a symbol names (a PDB, RTTI disabled):{pdbsyms}>
<##Remember these answers for the next run (a small file next to the plugin):{remember}>
<##Export a JSON report after parsing:{export_report}>{acts}>
""", {
            'FormChangeCb': F.FormChangeCb(self.OnFormChange),
            'search_area': F.RadGroupControl(("rdata", "alldata")),
            # one checkbox group, like the text that ran for years: the field
            # id of a group is given once, after its last item
            # (kernwin.hpp:8030), and its box title sits on the first item
            # (kernwin.hpp:8042), which is why "Report only" opens the box
            'acts': F.ChkGroupControl(("report_only", "rtti", "summary",
                                       "verbose", "exana", "mvvm", "mvcd",
                                       "rnvm", "rncd", "annotate", "pdbsyms",
                                       "remember", "export_report")),
        })

        self.dirtree = dirtree
        self.defaults = defaults
        self.executed = False
        #: what the five writing options were when the dialog opened, so that
        #: unticking "report only" gives them back instead of leaving them off
        self.opened_with = None

        # Compile (in order to populate the controls)
        self.Compile()
        self.set_default_settings(defaults)

    def OnFormChange(self, fid):
        # the defaults are set once: the dirtree note first, then what the
        # writing options were before "report only" can hide them
        if not self.executed:
            self.change_dirtree_settings()
            self.opened_with = {name: bool(getattr(self, name).checked)
                                for name in pci_config.WRITES}
            self.executed = True
        self.change_report_only_settings()
        return 1

    def change_dirtree_settings(self):
        # the answers of the last run are what the dialog shows, so a folder
        # option that was off last time stays off; without them (a first run,
        # or a console call) the three start on, as they always did
        for name in ("exana", "mvvm", "mvcd"):
            wanted = True if self.defaults is None else bool(
                getattr(self.defaults, name, True))
            self.SetControlValue(getattr(self, name), wanted)
        if not self.dirtree:
            self.EnableField(self.exana, False)
            self.EnableField(self.mvvm, False)
            self.EnableField(self.mvcd, False)
            self.SetControlValue(self.exana, False)
            self.SetControlValue(self.mvvm, False)
            self.SetControlValue(self.mvcd, False)

    def change_report_only_settings(self):
        """``report_only`` is shown, not hidden: the five are unticked and grey.

        A plan the dialog does not show is a plan the user cannot check.  When
        the box is ticked the five options that write to the database are
        unticked *and* disabled, so the dialog says what the run will do; when
        it is unticked they come back as they were when the dialog opened
        (``opened_with``), which is the only value a user can reason about.
        """
        writing = [getattr(self, name) for name in pci_config.WRITES]
        if self.report_only.checked:
            for control in writing:
                self.SetControlValue(control, False)
                self.EnableField(control, False)
            return
        for name, control in zip(pci_config.WRITES, writing):
            if name in ("exana", "mvvm", "mvcd") and not self.dirtree:
                # these three belong to the dirtree note: an IDA without
                # ida_dirtree keeps them off, whatever this option does
                continue
            self.EnableField(control, True)
            if self.opened_with is not None:
                self.SetControlValue(control, self.opened_with.get(name, False))

    def set_default_settings(self, defaults=None):
        """Fill the controls: the defaults of a run, or the last answers.

        One loop over ``pci_config.OPTIONS`` instead of twelve assignments: an
        option that reaches the config and not the form (or the other way) is
        the mistake this replaces, and ``tests/test_utils.TestOptions`` says so.
        """
        config = defaults or pci_config.pci_config()
        # a radio item has no "off": its setter writes its own position into
        # the group and ignores the value (py_kernwin_askform.py:387-393), so
        # ``alldata.selected = False`` would *select* "all data".  The winner
        # is set, and only the winner (round 154).
        if config.alldata:
            self.alldata.selected = True
        else:
            self.rdata.selected = True
        for name in pci_config.OPTIONS:
            control = getattr(self, name, None)
            if control is not None and hasattr(control, "checked"):
                control.checked = bool(getattr(config, name))

    @staticmethod
    def show(saved_path=None):
        """Run the dialog; the options of the user, or None when they canceled.

        The form is disposed on both paths: a canceled dialog used to leave it
        behind, because ``Free()`` was only called after a successful run.
        ``saved_path`` is where the answers of the last run are read from (the
        real one by default; a test passes its own file).
        """
        pcic = pci_config.saved(saved_path) or pci_config.pci_config()
        f = pci_form_t(dirtree=pcic.dirtree, defaults=pcic)

        try:
            if f.Execute() != 1:
                return None
            return pci_config.pci_config(
                alldata=f.alldata.selected, report_only=f.report_only.checked,
                rtti=f.rtti.checked,
                exana=f.exana.checked, mvvm=f.mvvm.checked, mvcd=f.mvcd.checked,
                rnvm=f.rnvm.checked, rncd=f.rncd.checked,
                summary=f.summary.checked, verbose=f.verbose.checked,
                annotate=f.annotate.checked, export_report=f.export_report.checked,
                pdbsyms=f.pdbsyms.checked, remember=f.remember.checked)
        finally:
            # Dispose the form, on every path
            f.Free()

# Usage (from the IDA console):
#     import pyclassinformer.pci_config_form as pci_config_form
#     config = pci_config_form.pci_form_t.show()
#     if config is not None:
#         import pyclassinformer.pyclassinformer as pci
#         pci.run_pci(config=config)
