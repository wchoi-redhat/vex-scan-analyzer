"""Classification tests built on trimmed real Red Hat CSAF VEX documents.

Run: python3 -m pytest tests/  (or python3 tests/test_vex_classifier.py)
"""
import json
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import rpmvercmp  # noqa: E402
from vex_classifier import Target, build_index, classify, evr_text  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")
RHEL98 = Target("9", "8", "x86_64")


def load(cve):
    with open(os.path.join(FIXTURES, f"{cve}.json"), encoding="utf-8") as f:
        return json.load(f)


def match(name, version, source_rpm, epoch=None):
    qualifiers = "arch=x86_64" + (f"&epoch={epoch}" if epoch else "") + f"&upstream={source_rpm}"
    return {"artifact": {"name": name, "version": version, "purl": f"pkg:rpm/redhat/{name}@{version}?{qualifiers}"}}


def verdict(cve, m, target=RHEL98):
    return classify(m, build_index(load(cve), target), target)


class ClassificationTest(unittest.TestCase):
    def test_mainline_fix_newer_than_installed_is_actionable(self):
        r = verdict("cve-2026-111497", match("libbrotli", "1.0.9-9.el9_7", "brotli-1.0.9-9.el9_7.src.rpm"))
        self.assertEqual(r["category"], "actionable")
        # The 9.8 mainline build is chosen over the older 9.7 mainline build
        self.assertEqual(evr_text(r["fixed_evr"]), "1.0.9-10.el9_8.1")

    def test_fixed_build_installed(self):
        r = verdict("cve-2026-111497", match("libbrotli", "1.0.9-10.el9_8.1", "brotli-1.0.9-10.el9_8.1.src.rpm"))
        self.assertEqual(r["category"], "vex_fixed_installed")

    def test_eus_only_fix_does_not_count_for_mainline(self):
        # Fixed only for RHEL 9.2 EUS; mainline RHEL 9 is known_affected
        r = verdict("cve-2023-52735", match("kernel", "5.14.0-687.5.3.el9_8", "kernel-5.14.0-687.5.3.el9_8.src.rpm"))
        self.assertEqual(r["category"], "affected_no_fix")

    def test_eus_target_uses_eus_fix(self):
        eus92 = Target("9", "2", "x86_64", stream="eus")
        r = verdict("cve-2023-52735", match("kernel", "5.14.0-284.30.1.el9_2", "kernel-5.14.0-284.30.1.el9_2.src.rpm"), eus92)
        self.assertEqual(r["category"], "actionable")
        self.assertTrue(evr_text(r["fixed_evr"]).startswith("5.14.0-284.80.1"))

    def test_will_not_fix_remediation(self):
        r = verdict("cve-2025-21760", match("kernel", "5.14.0-687.5.3.el9_8", "kernel-5.14.0-687.5.3.el9_8.src.rpm"))
        self.assertEqual(r["category"], "affected_no_fix")
        self.assertEqual(r["remediation"], "Will not fix")

    def test_binary_statement_from_real_document(self):
        r = verdict("cve-2026-4800", match("rhsm-icons", "6-2.el9", "subscription-manager-cockpit-6-2.el9.src.rpm"))
        self.assertEqual(r["category"], "affected_no_fix")

    def test_source_package_statement_applies_to_binary(self):
        doc = {
            "product_tree": {"branches": [{"category": "product_name", "name": "RHEL 9", "product": {
                "product_id": "red_hat_enterprise_linux_9", "name": "Red Hat Enterprise Linux 9",
                "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux:9"}}}]},
            "vulnerabilities": [{
                "product_status": {"known_affected": ["red_hat_enterprise_linux_9:python3.9"]},
                "remediations": [{"category": "no_fix_planned", "details": "Will not fix",
                                  "product_ids": ["red_hat_enterprise_linux_9:python3.9"]}],
            }],
        }
        m = match("python3-libs", "3.9.25-7.el9_8", "python3.9-3.9.25-7.el9_8.src.rpm")
        r = classify(m, build_index(doc, RHEL98), RHEL98)
        self.assertEqual(r["category"], "affected_no_fix")
        self.assertIn("python3.9", r["reason"])

    def test_container_image_only_entries_are_grype_only(self):
        # The CVE lists rhel9/podman container images, not the podman RPM
        r = verdict("cve-2026-21441", match("podman", "5.8.2-7.el9_8", "podman-5.8.2-7.el9_8.src.rpm", epoch="6"))
        self.assertEqual(r["category"], "grype_only_no_entry")

    def test_known_not_affected(self):
        r = verdict("cve-2026-45447", match("shim-x64", "16.1-7.el9", "shim-16.1-7.el9.src.rpm"))
        self.assertEqual(r["category"], "not_affected")

    def test_missing_document_states(self):
        m = match("kernel", "5.14.0-687.5.3.el9_8", "kernel-5.14.0-687.5.3.el9_8.src.rpm")
        self.assertEqual(classify(m, {"missing": "absent"}, RHEL98)["category"], "grype_only_no_vex")
        self.assertEqual(classify(m, {"missing": "unverified"}, RHEL98)["category"], "vex_unverified")

    def test_epoch_from_purl_is_respected(self):
        doc = {
            "product_tree": {"branches": [{"category": "product_name", "name": "BaseOS", "product": {
                "product_id": "BaseOS-9.8.0.Z.MAIN.EUS", "name": "Red Hat Enterprise Linux BaseOS (v. 9)",
                "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9::baseos"}}}]},
            "vulnerabilities": [{"product_status": {"fixed": ["BaseOS-9.8.0.Z.MAIN.EUS:vim-minimal-2:8.2.2637-27.el9_8.x86_64"]}}],
        }
        index = build_index(doc, RHEL98)
        older = match("vim-minimal", "8.2.2637-26.el9_8.4", "vim-8.2.2637-26.el9_8.4.src.rpm", epoch="2")
        self.assertEqual(classify(older, index, RHEL98)["category"], "actionable")
        # Without the epoch the installed build would look older than 2:..., so this guards the purl epoch path
        newer = match("vim-minimal", "8.2.2637-28.el9_8", "vim-8.2.2637-28.el9_8.src.rpm", epoch="2")
        self.assertEqual(classify(newer, index, RHEL98)["category"], "vex_fixed_installed")


def stream_doc(fixed_entries):
    products = [("BaseOS-9.8.0.Z.MAIN.EUS", "cpe:/o:redhat:enterprise_linux:9::baseos"),
                ("BaseOS-9.9.0.GA", "cpe:/o:redhat:enterprise_linux:9::baseos"),
                ("AppStream-9.8.0.Z.MAIN.EUS", "cpe:/a:redhat:enterprise_linux:9::appstream")]
    return {
        "product_tree": {"branches": [{"category": "product_name", "name": pid, "product": {
            "product_id": pid, "name": pid, "product_identification_helper": {"cpe": cpe}}} for pid, cpe in products]},
        "vulnerabilities": [{"product_status": {"fixed": fixed_entries}}],
    }


class FixedVersionSelectionTest(unittest.TestCase):
    # Real case CVE-2026-40355: the 9.9 GA build sorts below the 9.8 z-stream build
    KRB5 = stream_doc([
        "BaseOS-9.8.0.Z.MAIN.EUS:krb5-libs-0:1.21.1-10.el9_8.x86_64",
        "BaseOS-9.8.0.Z.MAIN.EUS:krb5-0:1.21.1-10.el9_8.src",
        "BaseOS-9.9.0.GA:krb5-libs-0:1.21.1-10.el9.x86_64",
        "BaseOS-9.9.0.GA:krb5-0:1.21.1-10.el9.src",
    ])

    def test_recommends_highest_fixed_build(self):
        r = classify(match("krb5-libs", "1.21.1-9.el9_8", "krb5-1.21.1-9.el9_8.src.rpm"),
                     build_index(self.KRB5, RHEL98), RHEL98)
        self.assertEqual(r["category"], "actionable")
        self.assertEqual(evr_text(r["fixed_evr"]), "1.21.1-10.el9_8")
        self.assertEqual(evr_text(r["source_fixed_evr"]), "1.21.1-10.el9_8")

    def test_ga_build_of_newer_minor_counts_as_fixed(self):
        r = classify(match("krb5-libs", "1.21.1-10.el9", "krb5-1.21.1-10.el9.src.rpm"),
                     build_index(self.KRB5, RHEL98), RHEL98)
        self.assertEqual(r["category"], "vex_fixed_installed")

    def test_other_stream_build_sorting_above_ga_is_not_fixed(self):
        # 1.21.1-10.el9_7 sorts above the 9.9 GA build 1.21.1-10.el9 but is not a listed fixed build
        r = classify(match("krb5-libs", "1.21.1-10.el9_7", "krb5-1.21.1-10.el9_7.src.rpm"),
                     build_index(self.KRB5, RHEL98), RHEL98)
        self.assertEqual(r["category"], "actionable")

    def test_subpackage_without_own_entry_compares_source_build(self):
        # Real case CVE-2026-13221: perl-AutoLoader (0:5.74-...) is built from perl (4:5.32.1-...)
        doc = stream_doc([
            "AppStream-9.8.0.Z.MAIN.EUS:perl-4:5.32.1-484.el9_8.x86_64",
            "AppStream-9.8.0.Z.MAIN.EUS:perl-4:5.32.1-484.el9_8.src",
        ])
        index = build_index(doc, RHEL98)
        old = match("perl-AutoLoader", "5.74-481.1.el9_6", "perl-5.32.1-481.1.el9_6.src.rpm", epoch="0")
        verdict = classify(old, index, RHEL98)
        self.assertEqual(verdict["category"], "actionable")
        self.assertTrue(verdict["fixed_is_source"])
        new = match("perl-AutoLoader", "5.74-484.el9_8", "perl-5.32.1-484.el9_8.src.rpm", epoch="0")
        self.assertEqual(classify(new, index, RHEL98)["category"], "vex_fixed_installed")


class RemediationRankTest(unittest.TestCase):
    def test_verdict_outranks_workaround_text(self):
        # Real case CVE-2024-47693: a long workaround text sorted before "Will not fix"
        doc = stream_doc([])
        doc["product_tree"]["branches"].append({"category": "product_name", "name": "RHEL 9", "product": {
            "product_id": "red_hat_enterprise_linux_9", "name": "Red Hat Enterprise Linux 9",
            "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux:9"}}})
        doc["vulnerabilities"] = [{
            "product_status": {"known_affected": ["red_hat_enterprise_linux_9:kernel"]},
            "remediations": [
                {"category": "workaround", "details": "If InfiniBand functionality is not required, blacklist ib_core.",
                 "product_ids": ["red_hat_enterprise_linux_9:kernel"]},
                {"category": "no_fix_planned", "details": "Will not fix", "product_ids": ["red_hat_enterprise_linux_9:kernel"]},
            ],
        }]
        r = classify(match("kernel", "5.14.0-687.5.3.el9_8", "kernel-5.14.0-687.5.3.el9_8.src.rpm"),
                     build_index(doc, RHEL98), RHEL98)
        self.assertEqual(r["remediation"], "Will not fix")
        self.assertIn("Will not fix", r["reason"])


class MultipleErrataTest(unittest.TestCase):
    def test_installed_build_listed_as_fixed(self):
        # Real case CVE-2026-43284: VEX lists 687.5.3 and 687.10.1 as fixed 9.8 builds
        doc = stream_doc([
            "BaseOS-9.8.0.Z.MAIN.EUS:kernel-0:5.14.0-687.5.3.el9_8.x86_64",
            "BaseOS-9.8.0.Z.MAIN.EUS:kernel-0:5.14.0-687.10.1.el9_8.x86_64",
        ])
        index = build_index(doc, RHEL98)
        r = classify(match("kernel", "5.14.0-687.5.3.el9_8", "kernel-5.14.0-687.5.3.el9_8.src.rpm"), index, RHEL98)
        self.assertEqual(r["category"], "vex_fixed_installed")
        self.assertIn("687.5.3", r["reason"])
        older = classify(match("kernel", "5.14.0-687.2.1.el9_8", "kernel-5.14.0-687.2.1.el9_8.src.rpm"), index, RHEL98)
        self.assertEqual(older["category"], "actionable")


class RpmVercmpTest(unittest.TestCase):
    def test_known_orderings(self):
        cmp = rpmvercmp._vercmp
        self.assertEqual(cmp("1.9.1", "1.10.0"), -1)
        self.assertEqual(cmp("2.0~rc1", "2.0"), -1)
        self.assertEqual(cmp("2.0^p1", "2.0"), 1)
        self.assertEqual(cmp("2.0^p1", "2.0.1"), -1)
        self.assertEqual(cmp("1.0a", "1.0"), 1)
        self.assertEqual(cmp("01", "1"), 0)
        self.assertEqual(cmp("a", "1"), -1)

    @unittest.skipIf(rpmvercmp._rpm is None, "python3-rpm not available")
    def test_parity_with_rpm_bindings(self):
        rng = random.Random(7)
        alphabet = "0123456789ab.~^_+Z"
        for _ in range(20000):
            a = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 7)))
            b = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 7)))
            try:
                expected = rpmvercmp._rpm.labelCompare(("0", a, ""), ("0", b, ""))
            except ValueError:
                continue
            self.assertEqual(rpmvercmp._vercmp(a, b), expected, (a, b))

    def test_parse_nevra(self):
        info = rpmvercmp.parse_nevra("python3-libs-0:3.9.18-3.el9_4.1.x86_64")
        self.assertEqual(info["name"], "python3-libs")
        self.assertEqual(info["evr"], ("0", "3.9.18", "3.el9_4.1"))
        self.assertEqual(rpmvercmp.parse_nevra("kernel.src")["name"], "kernel")
        self.assertEqual(rpmvercmp.source_name_from_rpm("python3.9-3.9.25-7.el9_8.src.rpm"), "python3.9")


if __name__ == "__main__":
    unittest.main()
