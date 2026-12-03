"""Mock of ida_loader."""


def get_file_type_name():
    """The name IDA shows for the file type of the current database."""
    import image
    return getattr(image.IMAGE, "filetype_name", "Portable executable for 80386 (PE)")
