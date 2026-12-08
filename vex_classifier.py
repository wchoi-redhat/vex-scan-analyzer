"""Classify Grype matches against Red Hat CSAF VEX documents.

Red Hat analyses and backports fixes for the CVEs that affect its packages
and publishes the verdict per product stream as CSAF VEX.  Grype's RHEL data
is derived from the same source, so for Red Hat RPMs the VEX document is the
authority: a Grype match is only meaningful when Red Hat VEX has a statement
for that package in the target product stream.

Categories (per Grype match = one CVE x one installed package):

  Group A - confirmed by Red Hat VEX (overlap)
    actionable            VEX lists a fixed build newer than the installed one
    vex_fixed_installed   VEX fixed build is already installed (Grype disagrees)
    affected_no_fix       VEX known_affected, no fix shipped (deferred / will not fix ...)
    under_investigation   Red Hat is still analysing
    not_affected          VEX known_not_affected (Grype false positive)
  Group B - Grype only (no Red Hat statement)
    grype_only_no_vex     Red Hat publishes no VEX document for the CVE
    grype_only_no_entry   VEX document exists but has no entry for this package
                          in the target product stream
  Group C - unverified
    vex_unverified        VEX document could not be checked (offline cache
                          subset / network error); not counted as Grype-only
"""
import re

from rpmvercmp import compare_evr, parse_nevra, purl_qualifiers, source_name_from_rpm, split_evr

GROUP_OF = {
    "actionable": "A",
    "vex_fixed_installed": "A",
    "affected_no_fix": "A",
    "under_investigation": "A",
    "not_affected": "A",
    "grype_only_no_vex": "B",
    "grype_only_no_entry": "B",
    "vex_unverified": "C",
}
CATEGORY_ORDER = list(GROUP_OF)

# Highest precedence first.  A binary-specific statement wins over a
# source-package statement (see _entries_for), and within one set of
# statements "fixed" wins so that an available update is never hidden.
STATUS_PRECEDENCE = ("fixed", "known_affected", "under_investigation", "known_not_affected")
_STATUS_ALIASES = {
    "fixed": "fixed",
    "first_fixed": "fixed",
    "known_affected": "known_affected",
    "first_affected": "known_affected",
    "last_affected": "known_affected",
    "under_investigation": "under_investigation",
    "known_not_affected": "known_not_affected",
}

REMEDIATION_RANK = {"no_fix_planned": 3, "none_available": 2, "workaround": 1}
REMEDIATION_LABELS = {
    "Will not fix": "Red Hat 수정 계획 없음 (Will not fix)",
    "Out of support scope": "지원 범위 밖 (Out of support scope)",
    "Fix deferred": "수정 연기 (Fix deferred)",
    "Affected": "영향 있음 · 패치 미제공 (Affected)",
}


class Target:
    """Product stream the scanned host consumes."""

    def __init__(self, major, minor=None, arch="x86_64", stream="mainline"):
        self.major = str(major).strip()
        self.minor = str(minor).strip() if minor not in (None, "") else None
        self.arch = arch or "x86_64"
        self.stream = (stream or "mainline").lower()

    @classmethod
    def from_os(cls, target_os, stream="mainline"):
        major = str(target_os.get("os_major") or "").strip()
        version = str(target_os.get("os_version") or "").strip()
        if not major and version:
            major = version.split(".")[0]
        minor = version.split(".")[1] if "." in version else None
        return cls(major or "9", minor, target_os.get("architecture") or "x86_64", stream)

    def describe(self):
        stream = {"mainline": ""}.get(self.stream, f" {self.stream.upper()}")
        version = f"{self.major}.{self.minor}" if self.minor and self.stream != "mainline" else self.major
        return f"RHEL {version}{stream}"


def _product_names(doc):
    found = {}

    def walk(branches):
        for branch in branches or []:
            product = branch.get("product") or {}
            if branch.get("category") == "product_name" and product.get("product_id"):
                helper = product.get("product_identification_helper") or {}
                found[product["product_id"]] = (product.get("name") or "", helper.get("cpe") or "")
            walk(branch.get("branches"))

    walk((doc.get("product_tree") or {}).get("branches"))
    return found


def _minor_of(product_id, major):
    match = re.search(rf"-{re.escape(major)}\.(\d+)\.\d+", product_id)
    return int(match.group(1)) if match else None


def select_products(doc, target):
    """Return {product_id: minor or None} for the target product stream."""
    major = re.escape(target.major)
    if target.stream == "mainline":
        cpe_re = re.compile(rf"^cpe:/[ao]:redhat:enterprise_linux:{major}(?::|$)")
    else:
        minor = re.escape(target.minor or "")
        stream = re.escape(target.stream)
        cpe_re = re.compile(rf"^cpe:/[ao]:redhat:rhel_{stream}:{major}\.{minor}(?::|$)")
    generic_re = re.compile(rf"^cpe:/[ao]:redhat:enterprise_linux:{major}$")

    selected = {}
    for pid, (_name, cpe) in _product_names(doc).items():
        if cpe_re.match(cpe) or generic_re.match(cpe):
            selected[pid] = _minor_of(pid, target.major)
    return selected


def _relationship_map(doc):
    mapping = {}
    for rel in (doc.get("product_tree") or {}).get("relationships") or []:
        full = (rel.get("full_product_name") or {}).get("product_id")
        if full:
            mapping[full] = (rel.get("relates_to_product_reference"), rel.get("product_reference"))
    return mapping


def _resolve(entry, relationships):
    if entry in relationships:
        return relationships[entry]
    pid, sep, component = entry.partition(":")
    return (pid, component) if sep else (pid, None)


def build_index(doc, target):
    """Index the VEX statements of the target stream by component name."""
    selected = select_products(doc, target)
    relationships = _relationship_map(doc)
    index = {}

    def slot(name):
        return index.setdefault(name, {"statuses": set(), "fixed": [], "remediations": set()})

    for vuln in doc.get("vulnerabilities") or []:
        for raw_status, entries in (vuln.get("product_status") or {}).items():
            status = _STATUS_ALIASES.get(raw_status)
            if not status:
                continue
            for entry in entries:
                pid, component = _resolve(entry, relationships)
                if pid not in selected or not component:
                    continue
                info = parse_nevra(component)
                if info["arch"] not in (None, "src", "noarch", target.arch):
                    continue
                item = slot(info["name"])
                item["statuses"].add(status)
                if status == "fixed" and info["evr"]:
                    item["fixed"].append((selected[pid] if selected[pid] is not None else -1,
                                          info["arch"] != "src", info["evr"], info["arch"]))
        for remediation in vuln.get("remediations") or []:
            category = remediation.get("category") or ""
            details = (remediation.get("details") or "").strip()
            if category == "vendor_fix":
                continue
            for entry in remediation.get("product_ids") or []:
                pid, component = _resolve(entry, relationships)
                if pid in selected and component:
                    slot(parse_nevra(component)["name"])["remediations"].add((category, details[:120].strip()))
    return {"index": index, "products": len(selected)}


def _fixed_candidates(fixed_list, want_binary):
    """Fixed EVRs of one kind: binary builds (host arch / noarch) or .src builds."""
    return [(minor, evr) for minor, is_binary, evr, _arch in fixed_list if is_binary == want_binary]


def _max_evr(evrs):
    best = None
    for evr in evrs:
        if best is None or compare_evr(evr, best) > 0:
            best = evr
    return best


def fixed_versions(fixed_list, host_minor, want_binary=True):
    """Return (recommended EVR, [current stream fixed EVRs]).

    recommended: the highest fixed build in the selected stream (what to update to).
    current:     fixed builds of stream minors >= the host minor (see is_fixed_installed).
    """
    candidates = _fixed_candidates(fixed_list, want_binary)
    if not candidates:
        return None, None
    recommended = _max_evr(evr for _m, evr in candidates)
    current = [evr for minor, evr in candidates
               if host_minor is None or minor < 0 or minor >= host_minor]
    return recommended, current or [recommended]


_DIST_TAG = re.compile(r"\.(el\d+(?:_\d+)?)")


def _dist_tag(evr):
    match = _DIST_TAG.search(evr[2] or "") if evr else None
    return match.group(1) if match else None


def fixed_build_installed(installed, recommended, current_builds):
    """Return the Red Hat fixed build the installed build satisfies, or None.

    Installed contains the fix when it is >= the recommended build, or >= a fixed
    build of the same dist stream (el9 GA vs el9_8 z-stream builds sort across
    streams in ways that do not imply the fix). VEX may list several fixed builds
    in one stream when a CVE was addressed by more than one erratum.
    """
    if compare_evr(installed, recommended) >= 0:
        return recommended
    tag = _dist_tag(installed)
    if not tag:
        return None
    matches = [evr for evr in current_builds if _dist_tag(evr) == tag and compare_evr(installed, evr) >= 0]
    return _max_evr(matches)


def evr_text(evr):
    if not evr:
        return None
    epoch, version, release = evr
    text = f"{version}-{release}" if release else version
    return f"{epoch}:{text}" if epoch and epoch != "0" else text


def package_context(match):
    artifact = match.get("artifact") or {}
    qualifiers = purl_qualifiers(artifact.get("purl"))
    version = artifact.get("version") or ""
    epoch = qualifiers.get("epoch") or "0"
    source = source_name_from_rpm(qualifiers.get("upstream"))
    for item in artifact.get("upstreams") or []:
        source = source or item.get("name")
    upstream = qualifiers.get("upstream") or ""
    source_vr = None
    if upstream.endswith(".src.rpm") and source:
        source_vr = upstream[len(source) + 1:-len(".src.rpm")]  # "<version>-<release>"
    return {
        "name": artifact.get("name") or "",
        "source": source,
        "installed_evr": split_evr(version, default_epoch=epoch) if version else None,
        "installed": version,
        "source_vr": source_vr,
    }


def _entries_for(index, pkg):
    binary = index.get(pkg["name"])
    if binary and binary["statuses"]:
        return binary, "binary"
    if pkg["source"] and pkg["source"] in index and index[pkg["source"]]["statuses"]:
        return index[pkg["source"]], "source"
    return None, None


def _installed_source_evr(pkg, fixed_evr):
    """Installed source RPM EVR; the source epoch is not in the purl, so borrow the fixed build's."""
    if not pkg.get("source_vr") or not fixed_evr:
        return None
    version, _, release = pkg["source_vr"].rpartition("-")
    return (fixed_evr[0], version, release) if version else None


def _source_fixed(index, pkg):
    entry = index.get(pkg["source"]) if pkg.get("source") else None
    return entry["fixed"] if entry else []


def classify(match, doc_state, target):
    """doc_state: {"index": ..., } from build_index, or {"missing": "absent"|"unverified"}."""
    pkg = package_context(match)
    result = {"pkg": pkg, "fixed_evr": None, "fixed_is_source": False, "source_fixed_evr": None, "remediation": None}

    if doc_state.get("missing") == "absent":
        result.update(category="grype_only_no_vex",
                      reason="Red Hat이 이 CVE의 VEX 문서를 발행하지 않음")
        return result
    if doc_state.get("missing") == "pending":
        result.update(category="vex_unverified",
                      reason="VEX 문서 갱신 대기 (최신본 다운로드 실패, 다음 동기화 때 재시도)")
        return result
    if doc_state.get("missing"):
        result.update(category="vex_unverified",
                      reason="VEX 문서를 확인하지 못함 (오프라인 캐시에 없음 또는 조회 실패)")
        return result

    entry, matched_by = _entries_for(doc_state["index"], pkg)
    if not entry:
        result.update(category="grype_only_no_entry",
                      reason=f"VEX 문서에 {target.describe()}의 이 패키지 항목이 없음")
        return result

    statuses = entry["statuses"]
    status = next(s for s in STATUS_PRECEDENCE if s in statuses)
    via = "" if matched_by == "binary" else f" (소스 패키지 {pkg['source']} 기준)"

    if status == "fixed":
        host_minor = int(target.minor) if target.minor and target.minor.isdigit() else None
        if matched_by == "binary":
            fixed_evr, threshold = fixed_versions(entry["fixed"], host_minor, want_binary=True)
            installed = pkg["installed_evr"]
            if fixed_evr is None:  # only .src builds listed: compare at source level
                fixed_evr, threshold = fixed_versions(entry["fixed"], host_minor, want_binary=False)
                installed = _installed_source_evr(pkg, fixed_evr)
        else:
            # Subpackages have their own version scheme: compare the installed source RPM
            fixed_evr, threshold = fixed_versions(entry["fixed"], host_minor, want_binary=False)
            installed = _installed_source_evr(pkg, fixed_evr)
        result["fixed_evr"] = fixed_evr
        result["fixed_is_source"] = installed is not pkg["installed_evr"]
        shown = pkg["installed"] if installed == pkg["installed_evr"] else f"{pkg['source']} {evr_text(installed)}"
        if fixed_evr is None or installed is None:
            result.update(category="actionable", reason=f"Red Hat VEX에 수정 빌드가 있음{via}")
        else:
            satisfied = fixed_build_installed(installed, fixed_evr, threshold)
            if satisfied is None:
                result.update(category="actionable",
                              reason=f"설치 {shown} < 수정 {evr_text(fixed_evr)}{via}")
            else:
                newer = "" if compare_evr(satisfied, fixed_evr) == 0 else f" · 최신 수정 빌드 {evr_text(fixed_evr)}"
                result.update(category="vex_fixed_installed",
                              reason=f"설치 {shown} ≥ Red Hat 수정 빌드 {evr_text(satisfied)}{newer}{via}")
        result["source_fixed_evr"] = fixed_versions(_source_fixed(doc_state["index"], pkg), host_minor, want_binary=False)[0]
        return result

    if status == "known_affected":
        # The verdict (no_fix_planned / none_available) outranks workaround advice text
        ranked = sorted(((REMEDIATION_RANK.get(c, 0), d) for c, d in entry["remediations"] if d),
                        key=lambda item: (-item[0], item[1]))
        detail = ranked[0][1] if ranked else None
        label = REMEDIATION_LABELS.get(detail, detail) if detail else "영향 있음 · 패치 미제공"
        result.update(category="affected_no_fix", remediation=detail,
                      reason=f"{label}{via}")
        return result

    if status == "under_investigation":
        result.update(category="under_investigation", reason=f"Red Hat 분석 중{via}")
        return result

    result.update(category="not_affected", reason=f"Red Hat VEX: 영향 없음 (known_not_affected){via}")
    return result
