"""RPM version comparison and NEVRA parsing.

Uses the system ``rpm`` Python bindings when available and falls back to a
pure-Python port of rpmvercmp (tilde, caret, alphanumeric segments, epoch).
"""
import re
from urllib.parse import parse_qs, unquote

try:  # python3-rpm is present on RHEL hosts but usually not inside a venv
    import rpm as _rpm
except ImportError:  # pragma: no cover - depends on the host
    _rpm = None

_SEGMENT = re.compile(r"([0-9]+|[a-zA-Z]+|~|\^)")
_ARCHES = r"(?:x86_64|noarch|src|aarch64|ppc64le|ppc64|s390x|s390|i686|i386)"
_NEVRA = re.compile(
    rf"^(?P<name>.+)-(?:(?P<epoch>\d+):)?(?P<version>[^-:]+)-(?P<release>[^-]+)\.(?P<arch>{_ARCHES})$"
)


def _vercmp(a, b):
    """Port of rpmvercmp() from rpm/rpmio/rpmvercmp.c."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        # Skip separators (anything that is not alnum, ~ or ^)
        while i < len(a) and not (a[i].isalnum() or a[i] in "~^"):
            i += 1
        while j < len(b) and not (b[j].isalnum() or b[j] in "~^"):
            j += 1

        # Tilde sorts before everything, even the end of the string
        if (i < len(a) and a[i] == "~") or (j < len(b) and b[j] == "~"):
            if not (i < len(a) and a[i] == "~"):
                return 1
            if not (j < len(b) and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue

        # Caret sorts after the end of the string but before anything else
        if (i < len(a) and a[i] == "^") or (j < len(b) and b[j] == "^"):
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue

        if not (i < len(a) and j < len(b)):
            break

        si, sj = i, j
        if a[i].isdigit():
            while i < len(a) and a[i].isdigit():
                i += 1
            while j < len(b) and b[j].isdigit():
                j += 1
            isnum = True
        else:
            while i < len(a) and a[i].isalpha() and a[i].isascii():
                i += 1
            while j < len(b) and b[j].isalpha() and b[j].isascii():
                j += 1
            isnum = False

        seg_a, seg_b = a[si:i], b[sj:j]
        if not seg_b:
            # Numeric segments are always newer than alpha segments
            return 1 if isnum else -1
        if isnum:
            seg_a, seg_b = seg_a.lstrip("0"), seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return 1 if len(seg_a) > len(seg_b) else -1
        if seg_a != seg_b:
            return 1 if seg_a > seg_b else -1

    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def _pure_label_compare(evr_a, evr_b):
    for x, y in zip(evr_a, evr_b):
        rc = _vercmp(x or "", y or "")
        if rc:
            return rc
    return 0


def split_evr(text, default_epoch="0"):
    """'2:8.2-26.el9' -> ('2', '8.2', '26.el9'); release may be ''."""
    epoch = default_epoch
    if ":" in text:
        epoch, text = text.split(":", 1)
    version, _, release = text.partition("-")
    return (epoch or "0", version, release)


def compare_evr(evr_a, evr_b):
    """Compare two (epoch, version, release) tuples. Returns -1, 0 or 1."""
    a = tuple(str(x or "") for x in evr_a)
    b = tuple(str(x or "") for x in evr_b)
    a = (a[0] or "0",) + a[1:]
    b = (b[0] or "0",) + b[1:]
    if _rpm is not None:
        return _rpm.labelCompare(a, b)
    return _pure_label_compare(a, b)


def parse_nevra(component):
    """Parse 'glibc-0:2.34-100.el9_4.2.x86_64' -> dict, or {'name': component}.

    Plain component names such as 'kernel' or 'kernel.src' (used by
    known_affected entries) yield only a name.
    """
    match = _NEVRA.match(component)
    if match:
        info = match.groupdict()
        return {
            "name": info["name"],
            "evr": (info["epoch"] or "0", info["version"], info["release"]),
            "arch": info["arch"],
        }
    name = component[:-4] if component.endswith(".src") else component
    return {"name": name, "evr": None, "arch": None}


def purl_qualifiers(purl):
    if not purl or "?" not in purl:
        return {}
    query = purl.split("?", 1)[1].split("#", 1)[0]
    return {k: unquote(v[0]) for k, v in parse_qs(query).items() if v}


def source_name_from_rpm(source_rpm):
    """'vim-8.2.2637-26.el9_8.4.src.rpm' -> 'vim'."""
    if not source_rpm:
        return None
    base = source_rpm[:-8] if source_rpm.endswith(".src.rpm") else source_rpm
    parts = base.rsplit("-", 2)
    return parts[0] if len(parts) == 3 else None
