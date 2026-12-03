import ida_idaapi
import ida_kernwin

ida_idaapi.require("pyclassinformer.pci_config")
import pyclassinformer.pci_config as pci_config


# --------------------------------------------------------------------------
class pci_form_t(ida_kernwin.Form):

    def __init__(self, dirtree=True):
        F = ida_kernwin.Form
        F.__init__(
            self,
            r"""PyClassInformer Options

{FormChangeCb}

<##Search area##Only .rdata section:{rdata}> <##All data sections:{alldata}>{search_area}>

<##Actions##Display RTTI parsed results on the Output window:{rtti}>
<##Print a summary of the parsed RTTI data:{summary}>
<##Also list virtual methods and vftable referrers in the Output window (verbose):{verbose}>
<##Display extra analysis result (IDA 7.7 or later):{exana}>
<##Create folders for classes and move virtual methods to them in Functions and Names subviews (IDA 7.7 or later):{mvvm}>
<##Move functions refer vftables to "possible ctors or dtors" folder under each class folder in Functions and Names subviews (IDA 7.7 or later):{mvcd}>
<##Rename virtual methods:{rnvm}>
<##Rename possible constructors and destructors:{rncd}>
<##Add comments to the vftable, the ctors/dtors (visible in the pseudocode) and the RTTI structures:{annotate}>
<##Also add vftables that only a symbol names (a PDB, RTTI disabled):{pdbsyms}>
<##Export a JSON report after parsing:{export_report}>{acts}>
""", {
            'FormChangeCb': F.FormChangeCb(self.OnFormChange),
            'search_area': F.RadGroupControl(("rdata", "alldata")),
            'acts': F.ChkGroupControl(("rtti", "summary", "verbose", "exana",
                                       "mvvm", "mvcd", "rnvm", "rncd", "annotate",
                                       "pdbsyms", "export_report")),
        })

        self.dirtree = dirtree
        self.executed = False

        # Compile (in order to populate the controls)
        self.Compile()
        self.set_default_settings()

    def OnFormChange(self, fid):
        # set only once when it is called
        if not self.executed:
            self.change_dirtree_settings()
            self.executed = True
        return 1

    def change_dirtree_settings(self):
        self.SetControlValue(self.exana, True)
        self.SetControlValue(self.mvvm, True)
        self.SetControlValue(self.mvcd, True)
        if not self.dirtree:
            self.EnableField(self.exana, False)
            self.EnableField(self.mvvm, False)
            self.EnableField(self.mvcd, False)
            self.SetControlValue(self.exana, False)
            self.SetControlValue(self.mvvm, False)
            self.SetControlValue(self.mvcd, False)

    def set_default_settings(self):
        self.rdata.selected = True
        self.rtti.checked = True
        self.summary.checked = True
        self.verbose.checked = False
        self.exana.checked = True
        self.mvvm.checked = True
        self.mvcd.checked = True
        self.rnvm.checked = True
        self.rncd.checked = True
        self.annotate.checked = True
        self.pdbsyms.checked = True
        self.export_report.checked = False

    @staticmethod
    def show():
        """Run the dialog; the options of the user, or None when they canceled.

        The form is disposed on both paths: a canceled dialog used to leave it
        behind, because ``Free()`` was only called after a successful run.
        """
        pcic = pci_config.pci_config()
        f = pci_form_t(dirtree=pcic.dirtree)

        try:
            if f.Execute() != 1:
                return None
            return pci_config.pci_config(
                alldata=f.alldata.selected, rtti=f.rtti.checked,
                exana=f.exana.checked, mvvm=f.mvvm.checked, mvcd=f.mvcd.checked,
                rnvm=f.rnvm.checked, rncd=f.rncd.checked,
                summary=f.summary.checked, verbose=f.verbose.checked,
                annotate=f.annotate.checked, export_report=f.export_report.checked,
                pdbsyms=f.pdbsyms.checked)
        finally:
            # Dispose the form, on every path
            f.Free()

# Usage (from the IDA console):
#     import pyclassinformer.pci_config_form as pci_config_form
#     config = pci_config_form.pci_form_t.show()
#     if config is not None:
#         import pyclassinformer.pyclassinformer as pci
#         pci.run_pci(config=config)
