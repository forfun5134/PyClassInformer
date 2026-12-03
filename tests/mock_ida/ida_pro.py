"""Mock of ida_pro (only the SDK version constant).

``pro.h:36`` defines ``#define IDA_SDK_VERSION 950``; the SWIG build exports it
as ``ida_pro.IDA_SDK_VERSION`` (and not, as one might expect, in ida_idaapi).
"""

IDA_SDK_VERSION = 950
