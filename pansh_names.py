"""Cloud ciphertext names and the aliases presented by the drive."""
from ntpath import splitext

from pansh_crypt import CryptError
from pansh_paths import LOCKED_SUFFIX

MAX_NAME_BYTES = 255 * 2


def has_locked_suffix(name: str) -> bool:
    return name.casefold().endswith(LOCKED_SUFFIX)


def strip_locked_suffix(name: str) -> str:
    if has_locked_suffix(name):
        return name[:-len(LOCKED_SUFFIX)] or "decrypted"
    return name


def encrypted_name(name: str) -> str:
    result = name + LOCKED_SUFFIX
    if len(result.encode("utf-16-le")) > MAX_NAME_BYTES:
        raise CryptError("文件名过长，请先缩短文件名再加密")
    return result


def ciphertext_name(name: str) -> str:
    return name if has_locked_suffix(name) else encrypted_name(name)


def available_name(name: str, occupied: set[str]) -> str:
    """Choose a free Windows filename from a set of case-folded names."""
    if name.casefold() not in occupied and len(name.encode("utf-16-le")) <= MAX_NAME_BYTES:
        return name
    stem, extension = splitext(name)
    if len(extension.encode("utf-16-le")) > MAX_NAME_BYTES - 32:
        stem, extension = name, ""
    stem_bytes = stem.encode("utf-16-le")
    for index in range(1, 10000):
        tail = f" ({index}){extension}"
        room = MAX_NAME_BYTES - len(tail.encode("utf-16-le"))
        prefix = stem_bytes[:room].decode("utf-16-le", errors="ignore").rstrip(" .") or "_"
        candidate = prefix + tail
        if candidate.casefold() not in occupied:
            return candidate
    raise CryptError("无法为同名文件生成新名称")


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
            unlocked = available_name(strip_locked_suffix(name), occupied)
            occupied.add(unlocked.casefold())
            names[docid] = name, unlocked
        else:
            names[docid] = name, name
    return names


def alias_target(name, files, names):
    return next((item for item in files if name == names[item["docid"]][1] and name != item["name"]), None)
