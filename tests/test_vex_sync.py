"""VEX index build / incremental sync tests (no network)."""
import datetime
import glob
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import vex_index  # noqa: E402
import vex_manager  # noqa: E402
from vex_classifier import Target, build_index, classify, evr_text  # noqa: E402

try:
    import zstandard
except ImportError:  # pragma: no cover - depends on the host
    zstandard = None

FIXTURES = os.path.join(ROOT, "tests", "fixtures")
RHEL98 = Target("9", "8", "x86_64")
SNAPSHOT = datetime.datetime(2026, 11, 8, 13, 0, tzinfo=datetime.timezone.utc)


def fixture(cve):
    with open(os.path.join(FIXTURES, f"{cve}.json"), encoding="utf-8") as f:
        return json.load(f)


def simple_doc(cve, title="t"):
    return {"document": {"title": title, "aggregate_severity": {"text": "Moderate"}},
            "product_tree": {"branches": [{"category": "product_name", "name": "RHEL 9", "product": {
                "product_id": "red_hat_enterprise_linux_9", "name": "Red Hat Enterprise Linux 9",
                "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux:9"}}}]},
            "vulnerabilities": [{"cve": cve, "product_status": {"known_affected": ["red_hat_enterprise_linux_9:kernel"]}}]}


def make_archive(docs, mtime=SNAPSHOT):
    """docs: {rel_path: dict} -> zstd-compressed tar bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for rel, doc in docs.items():
            data = json.dumps(doc).encode()
            info = tarfile.TarInfo(rel)
            info.size, info.mtime = len(data), int(mtime.timestamp())
            tar.addfile(info, io.BytesIO(data))
    return zstandard.ZstdCompressor().compress(raw.getvalue())


def feed(rows):
    return "\n".join(f'"{p}","{t}"' for p, t in rows)


class RoundTripTest(unittest.TestCase):
    """extract() + reconstruct() must classify exactly like the full document."""

    CASES = [
        ("cve-2026-111497", "libbrotli", "1.0.9-9.el9_7", "brotli-1.0.9-9.el9_7.src.rpm"),
        ("cve-2023-52735", "kernel", "5.14.0-687.5.3.el9_8", "kernel-5.14.0-687.5.3.el9_8.src.rpm"),
        ("cve-2025-21760", "kernel", "5.14.0-687.5.3.el9_8", "kernel-5.14.0-687.5.3.el9_8.src.rpm"),
        ("cve-2026-4800", "rhsm-icons", "6-2.el9", "subscription-manager-cockpit-6-2.el9.src.rpm"),
        ("cve-2026-21441", "podman", "5.8.2-7.el9_8", "podman-5.8.2-7.el9_8.src.rpm"),
        ("cve-2026-45447", "shim-x64", "16.1-7.el9", "shim-16.1-7.el9.src.rpm"),
    ]

    def test_identical_classification(self):
        targets = [RHEL98, Target("9", "2", "x86_64", stream="eus"), Target("8", "10", "x86_64"),
                   Target("10", "1", "aarch64")]
        for cve, name, version, src in self.CASES:
            full = fixture(cve)
            minimal = vex_index.reconstruct(*[v for i, v in enumerate(vex_index.extract(full)) if i != 2])
            m = {"artifact": {"name": name, "version": version,
                              "purl": f"pkg:rpm/redhat/{name}@{version}?arch=x86_64&upstream={src}"}}
            for target in targets:
                a = classify(m, build_index(full, target), target)
                b = classify(m, build_index(minimal, target), target)
                self.assertEqual((a["category"], evr_text(a["fixed_evr"]), a["remediation"], a["reason"]),
                                 (b["category"], evr_text(b["fixed_evr"]), b["remediation"], b["reason"]),
                                 (cve, target.describe()))

    def test_colon_in_product_id_survives(self):
        doc = simple_doc("CVE-2026-9")
        doc["product_tree"]["branches"][0]["product"]["product_id"] = "odd:pid"
        doc["product_tree"]["relationships"] = [{"full_product_name": {"product_id": "X1"},
                                                 "product_reference": "kernel", "relates_to_product_reference": "odd:pid"}]
        doc["vulnerabilities"][0]["product_status"] = {"known_affected": ["X1"]}
        minimal = vex_index.reconstruct(doc["document"]["title"], "Moderate", vex_index.extract(doc)[3])
        m = {"artifact": {"name": "kernel", "version": "5.14.0-1.el9", "purl": "pkg:rpm/redhat/kernel@5.14.0-1.el9?arch=x86_64"}}
        self.assertEqual(classify(m, build_index(minimal, RHEL98), RHEL98)["category"], "affected_no_fix")

    def test_document_without_rhel_products_keeps_a_row(self):
        doc = simple_doc("CVE-2026-8")
        doc["product_tree"]["branches"][0]["product"]["product_identification_helper"]["cpe"] = "cpe:/a:redhat:openshift:4"
        title, severity, released, body = vex_index.extract(doc)
        self.assertIsNone(body)
        minimal = vex_index.reconstruct(title, severity, body)
        m = {"artifact": {"name": "kernel", "version": "1-1.el9", "purl": "pkg:rpm/redhat/kernel@1-1.el9?arch=x86_64"}}
        self.assertEqual(classify(m, build_index(minimal, RHEL98), RHEL98)["category"], "grype_only_no_entry")


@unittest.skipIf(zstandard is None, "zstandard not installed")
class SyncTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = self.tmp.name
        self.archive_docs = {
            "2026/cve-2026-0001.json": simple_doc("CVE-2026-0001", "old"),
            "2026/cve-2026-0002.json": simple_doc("CVE-2026-0002"),
            "2025/cve-2025-0009.json": simple_doc("CVE-2025-0009"),
        }
        self.archive = make_archive(self.archive_docs)
        self.changes = feed([("2026/cve-2026-0001.json", "2026-11-12T10:00:00+00:00"),
                             ("2026/cve-2026-0003.json", "2026-11-10T09:00:00+00:00"),
                             ("2024/cve-2024-0001.json", "2025-01-01T00:00:00+00:00")])
        self.deletions = feed([("2025/cve-2025-0009.json", "2026-11-11T00:00:00+00:00")])
        self.remote = {"2026/cve-2026-0001.json": simple_doc("CVE-2026-0001", "new"),
                       "2026/cve-2026-0003.json": simple_doc("CVE-2026-0003")}
        self.fail = set()

    def tearDown(self):
        self.tmp.cleanup()

    def manager(self):
        test = self

        class Fake(vex_manager.RedHatVEXManager):
            def _fetch_index(self, name):
                return test.changes if name == "changes.csv" else test.deletions

            def _get_document(self, rel_path, attempts=3):
                if rel_path in test.fail:
                    raise RuntimeError("network down")
                if rel_path not in test.remote:
                    raise FileNotFoundError(rel_path)
                return json.dumps(test.remote[rel_path]).encode()

            def _is_gone_upstream(self, rel_path):
                return rel_path not in test.remote

        return Fake(self.data)

    def build(self, mgr, sha=None):
        stream = io.BytesIO(self.archive)
        return mgr._build_and_publish("csaf_vex_2026-11-08.tar.zst", None, stream=stream,
                                      expected_sha=sha or hashlib.sha256(self.archive).hexdigest())

    def test_stream_build_replays_feed_before_publish(self):
        mgr = self.manager()
        result = self.build(mgr)
        self.assertTrue(result["success"])
        self.assertEqual(result["documents"], 3)
        self.assertEqual(result["replay"]["status"], "success")
        reader = mgr.reader()
        state, doc = reader.lookup("CVE-2026-0001")
        self.assertEqual((state, doc["document"]["title"]), ("present", "new"))     # change replayed
        self.assertEqual(reader.lookup("CVE-2026-0003")[0], "present")              # new document
        self.assertEqual(reader.lookup("CVE-2025-0009")[0], "missing")              # confirmed deletion
        reader.close()
        self.assertTrue(mgr.index_complete())
        meta = mgr.read_sync_state()
        self.assertEqual(meta["snapshot"], SNAPSHOT.isoformat())
        self.assertEqual(meta["checkpoint"], "2026-11-12T10:00:00+00:00")
        self.assertFalse(glob.glob(os.path.join(self.data, "index", ".build-*")))  # staged dir cleaned

    def test_sha256_mismatch_keeps_previous_index(self):
        mgr = self.manager()
        self.build(mgr)
        before = mgr.read_sync_state()["documents"]
        with self.assertRaises(ValueError):
            self.build(mgr, sha="0" * 64)
        self.assertEqual(mgr.read_sync_state()["documents"], before)
        self.assertFalse(glob.glob(os.path.join(self.data, "index", ".build-*")))

    def test_failed_download_becomes_pending_and_is_retried(self):
        self.fail = {"2026/cve-2026-0003.json"}
        mgr = self.manager()
        result = self.build(mgr)
        self.assertEqual(result["replay"]["status"], "partial")
        reader = mgr.reader()
        self.assertEqual(reader.lookup("CVE-2026-0003")[0], "pending")
        reader.close()
        self.assertIsNone(mgr.last_successful_sync())

        self.fail = set()
        retry = mgr._incremental(mgr.index)
        self.assertEqual(retry["status"], "success")
        reader = mgr.reader()
        self.assertEqual(reader.lookup("CVE-2026-0003")[0], "present")
        reader.close()
        self.assertEqual(mgr.index.pending(), {})

    def test_truncated_feed_is_rejected_and_index_stays_incomplete(self):
        self.changes = feed([("2026/cve-2026-0001.json", "2026-11-12T10:00:00+00:00")])  # no row older than window
        mgr = self.manager()
        result = self.build(mgr)
        self.assertEqual(result["replay"]["status"], "error")
        self.assertFalse(mgr.index_complete())

    def test_rebuild_with_failed_replay_keeps_complete_index(self):
        mgr = self.manager()
        self.build(mgr)
        self.assertTrue(mgr.index_complete())
        self.changes = feed([("2026/cve-2026-0001.json", "2026-11-12T10:00:00+00:00")])  # truncated feed
        with self.assertRaises(RuntimeError):
            self.build(mgr)
        self.assertTrue(mgr.index_complete())
        reader = mgr.reader()
        self.assertEqual(reader.lookup("CVE-2026-0003")[0], "present")
        reader.close()
        self.assertFalse(glob.glob(os.path.join(self.data, "index", ".build-*")))

    def test_overlap_rows_already_applied_are_not_refetched(self):
        mgr = self.manager()
        self.build(mgr)
        fetched = []
        original = mgr._get_document

        def counting(rel_path, attempts=3):
            fetched.append(rel_path)
            return original(rel_path, attempts)
        mgr._get_document = counting
        again = mgr._incremental(mgr.index)            # same feed again: everything inside the overlap
        self.assertEqual(again["status"], "success")
        self.assertEqual(fetched, [])
        self.assertEqual(again["skipped_already_applied"], 1)  # only cve-2026-0001 is inside the 24 h overlap

        # A newer change of the same document is fetched again
        self.changes = feed([("2026/cve-2026-0001.json", "2026-11-12T11:00:00+00:00"),
                             ("2026/cve-2026-0003.json", "2026-11-10T09:00:00+00:00"),
                             ("2024/cve-2024-0001.json", "2025-01-01T00:00:00+00:00")])
        mgr._incremental(mgr.index)
        self.assertEqual(fetched, ["2026/cve-2026-0001.json"])

    def test_deleted_then_republished_document_is_fetched(self):
        mgr = self.manager()
        self.build(mgr)
        # CVE-2026-0001 is deleted upstream ...
        del self.remote["2026/cve-2026-0001.json"]
        self.deletions = feed([("2026/cve-2026-0001.json", "2026-11-12T12:00:00+00:00")])
        mgr._incremental(mgr.index)
        self.assertNotIn("2026/cve-2026-0001.json", mgr.index.applied())
        reader = mgr.reader()
        self.assertEqual(reader.lookup("CVE-2026-0001")[0], "missing")
        reader.close()
        # ... and published again later
        self.remote["2026/cve-2026-0001.json"] = simple_doc("CVE-2026-0001", "again")
        self.deletions = feed([])
        self.changes = feed([("2026/cve-2026-0001.json", "2026-11-12T13:00:00+00:00"),
                             ("2024/cve-2024-0001.json", "2025-01-01T00:00:00+00:00")])
        mgr._incremental(mgr.index)
        reader = mgr.reader()
        state, doc = reader.lookup("CVE-2026-0001")
        reader.close()
        self.assertEqual((state, doc["document"]["title"]), ("present", "again"))

    def test_applied_records_outside_window_are_pruned(self):
        mgr = self.manager()
        self.build(mgr)
        mgr.index.apply(applied={"2020/cve-2020-0001.json": "2020-01-01T00:00:00+00:00"})
        mgr._incremental(mgr.index)
        self.assertNotIn("2020/cve-2020-0001.json", mgr.index.applied())

    def test_archive_auto_update_switch(self):
        mgr = self.manager()
        self.build(mgr)
        checked = []
        mgr.get_latest_archive_name = lambda: checked.append(1) or "csaf_vex_2026-11-15.tar.zst"
        def no_rebuild(*_a, **_k):
            raise AssertionError("rebuild must not run when the switch is off")
        mgr._build_and_publish = no_rebuild
        mgr.auto_archive = False
        self.assertEqual(mgr.sync_updates()["status"], "success")
        self.assertEqual(checked, [])
        self.assertFalse(vex_manager.RedHatVEXManager(self.data, offline=True, auto_archive=True).auto_archive)

    def test_on_demand_fetch_without_archive(self):
        mgr = self.manager()
        status = mgr.fetch_documents(["CVE-2026-0003", "CVE-2026-7777"])
        self.assertEqual(status, {"CVE-2026-0003": "ok", "CVE-2026-7777": "not_found"})
        self.assertFalse(mgr.has_full_archive())
        reader = mgr.reader()
        self.assertEqual(reader.lookup("CVE-2026-0003")[0], "present")
        reader.close()

    def test_offline_and_missing_archive(self):
        self.assertEqual(vex_manager.RedHatVEXManager(self.data, offline=True).sync_updates()["status"], "offline")
        self.assertEqual(self.manager().sync_updates()["status"], "no_archive")

    def test_traversal_rows_rejected(self):
        since = datetime.datetime(2026, 11, 1, tzinfo=datetime.timezone.utc)
        rows, _ = vex_manager.RedHatVEXManager._rows_newer_than(
            feed([("../../etc/passwd", "2026-11-10T00:00:00+00:00")]), since)
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
