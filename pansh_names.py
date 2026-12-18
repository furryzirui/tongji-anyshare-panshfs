"""Stable drive-only names for files whose contents are still locked."""
from hashlib import sha256

from pansh_paths import LOCKED_SUFFIX


def locked_names(files, directories) -> dict[str, str]:
    """Reserve every real name before assigning aliases to a directory's files."""
    reserved = {item["name"].casefold() for item in (*files, *directories)}
    aliases = {}
    for item in sorted(files, key=lambda item: (item["name"].casefold(), item["docid"])):
        original = item["name"]
        name = original + LOCKED_SUFFIX
        if name.casefold() in reserved or len(name.encode("utf-16-le")) > 510:
            # Leave space for the extension, including for very long Unicode names.
            prefix = original.encode("utf-16-le")[:360].decode("utf-16-le", errors="ignore")
            identity = sha256(item["docid"].encode()).hexdigest()[:12]
            stem = f"{prefix}~{identity}"
            name = stem + LOCKED_SUFFIX
            index = 2
            while name.casefold() in reserved:
                name = f"{stem}-{index}{LOCKED_SUFFIX}"
                index += 1
        reserved.add(name.casefold())
        aliases[item["docid"]] = name
    return aliases
