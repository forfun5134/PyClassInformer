"""Mock of ida_xref."""

#: xref.hpp:209 (XREF_ enumeration flags)
XREF_ALL = 0x00
XREF_NOFLOW = 0x01
XREF_FAR = XREF_NOFLOW
XREF_DATA = 0x02
XREF_CODE = 0x04
XREF_EA = 0x08
XREF_TID = 0x10
XREF_EXACT = 0x20   # IDA 9.5; first_to(): only xrefs to the exact address

dr_U = 0
dr_O = 1
dr_W = 2
dr_R = 3
dr_T = 4
dr_I = 5
