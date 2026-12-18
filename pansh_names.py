"""Cloud ciphertext names and the aliases presented by the drive."""
from hashlib import sha256
from ntpath import splitext

from pansh_crypt import CryptError
from pansh_paths import LOCKED_SUFFIX


def has_locked_suffix(name: str) -> bool:
    return name.casefold().endswith(LOCKED_SUFFIX)


def strip_locked_suffix(name: str) -> str:
    if has_locked_suffix(name) and len(name) > len(LOCKED_SUFFIX):
        return name[:-len(LOCKED_SUFFIX)]
    return name


def encrypted_name(name: str) -> str:
    result = name + LOCKED_SUFFIX
    if len(result.encode("utf-16-le")) > 510:
        raise CryptError("文件名过长，请先缩短文件名再加密")
    return result


def ciphertext_name(name: str) -> str:
    return name if has_locked_suffix(name) else encrypted_name(name)


def _available(name: str, occupied: set[str], docid: str) -> str:
    if name.casefold() not in occupied and len(name.encode("utf-16-le")) <= 510:
        return name
    stem, extension = splitext(name)
    if len(extension.encode("utf-16-le")) > 80:
        stem, extension = name, ""
    stem = stem.encode("utf-16-le")[:350].decode("utf-16-le", errors="ignore")
    stem += "~" + sha256(docid.encode()).hexdigest()[:12]
    candidate = stem + extension
    index = 2
    while candidate.casefold() in occupied:
        candidate = f"{stem}-{index}{extension}"
        index += 1
    return candidate


def file_view_names(files, directories) -> dict[str, tuple[str, str]]:
    """Return each file's possible locked and unlocked display names.

    Allocate from cloud metadata so path lookup can reverse a displayed name
    without downloading the headers of every other file in the directory.
    """
    occupied = {item["name"].casefold() for item in (*files, *directories)}
    names = {}
    for item in sorted(files, key=lambda entry: (entry["name"].casefold(), entry["docid"])):
        name, docid = item["name"], item["docid"]
        if has_locked_suffix(name):
            unlocked = _available(strip_locked_suffix(name), occupied, docid)
            occupied.add(unlocked.casefold())
            names[docid] = name, unlocked
        else:
            locked = _available(name + LOCKED_SUFFIX, occupied, docid)
            occupied.add(locked.casefold())
            names[docid] = locked, name
    return names


def alias_target(name, files, names):
    return next((item for item in files if name in names[item["docid"]] and name != item["name"]), None)
