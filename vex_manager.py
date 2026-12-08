"""Red Hat CSAF VEX synchronisation into the compact local index (vex_index.py).

Full build: archive_latest.txt -> csaf_vex_<date>.tar.zst is *streamed* into a staged index
(sha256-checked, nothing extracted), the incremental feed since the archive snapshot is replayed
into the staged file, and only then is it published atomically.
Incremental: changes.csv / deletions.csv rows newer than the checkpoint (24 h replay overlap for
feed checkpoints), plus the pending retry list; deletions only after an authoritative 404; all
fetched documents are applied in one transaction (whole-document replace per CVE).
Every writer (full build, incremental, on-demand fetch) holds the same flock.
"""
import csv
import datetime
import fcntl
import json
import os
import re
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

import vex_index
from vex_index import VexIndex, cve_of, utcnow

BASE_URL = "https://security.access.redhat.com/data/csaf/v2/vex/"
CVE_ID_RE = re.compile(r"^CVE-(\d{4})-\d{4,}$")
DELTA_PATH_RE = re.compile(r"^\d{4}/cve-\d{4}-\d{4,}\.json$")
DELTA_OVERLAP = datetime.timedelta(hours=24)       # replay window for late/out-of-order feed rows
BIG_DOC_BYTES = 32 * 1024 * 1024                   # parsed one at a time (a 110 MB doc needs ~1 GB parsed)
MIN_FREE_BYTES = 1024 * 1024 * 1024                # staged index + previous generation + headroom
_BIG_DOC_LOCK = threading.Lock()


class _SyncLock:
    """Interprocess lock (flock): one writer for the VEX index at a time."""

    def __init__(self, path):
        self.path = path
        self.handle = None

    def acquire(self, wait, timeout=600):
        handle = open(self.path, "a+")
        deadline = time.monotonic() + (timeout if wait else 0)
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.handle = handle
                return True
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    handle.close()
                    return False
                time.sleep(1)

    def release(self):
        if self.handle:
            fcntl.flock(self.handle, fcntl.LOCK_UN)
            self.handle.close()
            self.handle = None


def _already_applied(stored, ts):
    """True when the stored feed timestamp is at or after this changes.csv row's timestamp."""
    if not stored:
        return False
    try:
        stamp = datetime.datetime.fromisoformat(stored)
    except ValueError:
        return False
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=datetime.timezone.utc)
    return stamp >= ts


def _already_applied_after(stored, since):
    """True when the stored feed timestamp is newer than ``since`` (still inside the replay window)."""
    if not stored:
        return False
    try:
        stamp = datetime.datetime.fromisoformat(stored)
    except ValueError:
        return False
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=datetime.timezone.utc)
    return stamp > since


def cve_rel_path(cve_id):
    match = CVE_ID_RE.match(cve_id or "")
    return f"{match.group(1)}/{cve_id.lower()}.json" if match else None


class RedHatVEXManager:
    def __init__(self, data_dir="/var/lib/vex-scan-app/data/vex_db", offline=False, auto_archive=True):
        self.data_dir = data_dir
        self.offline = offline
        # Weekly snapshot check (archive_latest.txt) during sync; offline mode never touches the network
        self.auto_archive = auto_archive and not offline
        os.makedirs(data_dir, exist_ok=True)
        self.index = VexIndex(os.path.join(data_dir, "index"))
        self._lock_path = os.path.join(data_dir, ".sync.lock")

    # ------------------------------------------------------------ state
    def _meta(self):
        return self.index.meta() if self.index.usable() else {}

    def has_full_archive(self):
        """An index built from a full archive exists."""
        return bool(self._meta().get("archive"))

    def index_complete(self):
        """Archive + replayed feed: a missing document really means Red Hat publishes none."""
        meta = self._meta()
        return bool(meta.get("archive")) and meta.get("complete") == "1"

    def archive_name(self):
        return self._meta().get("archive")

    def read_sync_state(self):
        meta = self._meta()
        try:
            last_result = json.loads(meta.get("last_result") or "{}")
        except ValueError:
            last_result = {}
        return {
            "checkpoint": meta.get("checkpoint"),
            "checkpoint_source": meta.get("checkpoint_source"),
            "last_success": meta.get("last_success"),
            "last_run": meta.get("last_run"),
            "last_result": last_result,
            "pending": self.index.pending() if meta else {},
            "archive": meta.get("archive"),
            "snapshot": meta.get("snapshot"),
            "complete": meta.get("complete") == "1",
            **self.index.stats(),
        }

    def checkpoint(self):
        value = self._meta().get("checkpoint")
        try:
            return datetime.datetime.fromisoformat(value) if value else None
        except ValueError:
            return None

    def last_successful_sync(self):
        value = self._meta().get("last_success")
        try:
            return datetime.datetime.fromisoformat(value) if value else None
        except ValueError:
            return None

    def reader(self):
        """Read-only snapshot of the index for one analysis (None when no index yet)."""
        return self.index.reader()

    # ------------------------------------------------------------ network helpers (overridden in tests)
    def get_latest_archive_name(self):
        if self.offline:
            return None
        try:
            resp = requests.get(BASE_URL + "archive_latest.txt", timeout=10)
            if resp.status_code == 200:
                return resp.text.strip()
        except requests.RequestException as e:
            print(f"Failed to fetch archive_latest.txt: {e}")
        return None

    def _fetch_index(self, name, attempts=3):
        for attempt in range(1, attempts + 1):
            try:
                resp = requests.get(BASE_URL + name, timeout=120)
                resp.raise_for_status()
                return resp.text
            except requests.RequestException:
                if attempt == attempts:
                    raise
                time.sleep(5 * attempt)

    def _is_gone_upstream(self, rel_path):
        """Confirm a deletion: True only on an authoritative 404/410."""
        resp = requests.head(BASE_URL + rel_path, timeout=30, allow_redirects=True)
        if resp.status_code in (404, 410):
            return True
        resp.raise_for_status()
        return False

    def _get_document(self, rel_path, attempts=3):
        """Raw document bytes; raises FileNotFoundError on 404, other errors after retries."""
        for attempt in range(1, attempts + 1):
            try:
                resp = requests.get(BASE_URL + rel_path, timeout=60)
                if resp.status_code in (404, 410):
                    raise FileNotFoundError(rel_path)
                resp.raise_for_status()
                if len(resp.content) > vex_index.MAX_DOC_BYTES:
                    raise ValueError(f"{rel_path} larger than {vex_index.MAX_DOC_BYTES} bytes")
                return resp.content
            except requests.RequestException:
                if attempt == attempts:
                    raise
                time.sleep(2 * attempt)

    def _fetch_row(self, rel_path):
        """Download + extract one document -> index row (big documents parsed one at a time)."""
        data = self._get_document(rel_path)
        if len(data) > BIG_DOC_BYTES:
            with _BIG_DOC_LOCK:
                return vex_index.extract(json.loads(data))
        return vex_index.extract(json.loads(data))

    # ------------------------------------------------------------ full build
    def initialize_full_archive(self, progress=None):
        """Stream the latest full archive into a new index, replay the feed, publish."""
        if self.offline:
            return {"success": False, "reason": "offline",
                    "message": "오프라인 모드에서는 VEX 아카이브를 내려받을 수 없습니다. 준비한 번들을 가져오세요."}
        free = shutil.disk_usage(self.data_dir).free
        if free < MIN_FREE_BYTES:
            return {"success": False, "reason": "insufficient_space", "free_gb": round(free / 1024 ** 3, 1),
                    "required_gb": round(MIN_FREE_BYTES / 1024 ** 3, 1),
                    "message": f"VEX 인덱스 구축에 필요한 여유 공간(약 1GiB)이 부족합니다 (여유 {free / 1024 ** 3:.1f}GiB)."}
        archive = self.get_latest_archive_name()
        if not archive or not vex_index.ARCHIVE_RE.match(archive):
            return {"success": False, "reason": "no_archive_name", "message": f"최신 VEX 아카이브 이름을 확인하지 못했습니다: {archive!r}"}
        lock = _SyncLock(self._lock_path)
        if not lock.acquire(wait=False):
            return {"success": False, "reason": "busy", "message": "다른 VEX 동기화가 진행 중입니다."}
        try:
            return self._build_and_publish(archive, progress)
        except Exception as e:
            return {"success": False, "reason": "build_failed", "message": f"VEX 아카이브 인덱스 구축 실패: {e}"}
        finally:
            lock.release()

    def _build_and_publish(self, archive, progress, stream=None, expected_sha=None):
        report = progress or (lambda *_a, **_k: None)
        resp = None
        try:
            if stream is None:
                sha = requests.get(BASE_URL + archive + ".sha256", timeout=30)
                sha.raise_for_status()
                expected_sha = sha.text.split()[0]
                resp = requests.get(BASE_URL + archive, stream=True, timeout=300)
                resp.raise_for_status()
                resp.raw.decode_content = True
                stream = resp.raw
            report(f"VEX 아카이브 {archive}를 스트림으로 인덱싱합니다 (압축 해제 파일을 만들지 않음).")
            staged, info = vex_index.build_staged(self.index.base_dir, stream, archive, expected_sha, report)
        finally:
            if resp is not None:
                resp.close()
        try:
            staged_index = VexIndex(os.path.dirname(staged))
            replay = self._incremental(staged_index, report) if not self.offline else \
                {"status": "skipped", "message": "오프라인 가져오기: 증분은 다음 온라인 동기화 때 반영됩니다."}
            if replay.get("status") == "error" and not self.offline and self.index_complete():
                # Never replace a complete index with one whose feed replay failed
                raise RuntimeError(f"새 인덱스의 증분 반영 실패로 기존 인덱스를 유지합니다: {replay.get('message')}")
            vex_index.publish(self.index.base_dir, staged)
        except BaseException:
            shutil.rmtree(os.path.dirname(staged), ignore_errors=True)
            raise
        return {"success": True, "message": f"VEX 인덱스 구축 완료: 문서 {info['documents']:,}개 · {replay.get('message', '')}",
                **info, "replay": replay, **self.index.stats()}

    def import_archive(self, archive_path, progress=None):
        """Air-gapped: build from a local csaf_vex_<date>.tar.zst (checked against <archive>.sha256 when present)."""
        name = os.path.basename(archive_path)
        sha_file = archive_path + ".sha256"
        expected = open(sha_file, encoding="utf-8").read().split()[0] if os.path.exists(sha_file) else None
        lock = _SyncLock(self._lock_path)
        if not lock.acquire(wait=True):
            raise RuntimeError("다른 VEX 동기화가 진행 중입니다.")
        try:
            with open(archive_path, "rb") as stream:
                result = self._build_and_publish(name, progress, stream=stream, expected_sha=expected)
            return {**result, "sha256_checked": bool(expected)}
        finally:
            lock.release()

    # ------------------------------------------------------------ incremental
    @staticmethod
    def _rows_newer_than(text, since):
        """Return ([(path, ts)], oldest_ts) for valid rows newer than ``since`` (all rows scanned)."""
        rows, oldest = [], None
        for row in csv.reader(text.splitlines()):
            if not row:
                continue
            if len(row) < 2:
                raise ValueError(f"malformed feed row: {row!r}")
            path, stamp = row[0].strip(), row[1].strip()
            ts = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=datetime.timezone.utc)
            oldest = ts if oldest is None or ts < oldest else oldest
            if ts > since and DELTA_PATH_RE.match(path):
                rows.append((path, ts))
        return rows, oldest

    def sync_updates(self, progress=None, wait=False, max_workers=8):
        """Rebuild when Red Hat publishes a new archive, else apply the incremental feed.

        result["status"]: success | partial | error | busy | offline | no_archive.
        """
        if self.offline:
            return {"status": "offline", "success": False, "message": "오프라인 모드에서는 동기화하지 않습니다."}
        if not self.has_full_archive():
            return {"status": "no_archive", "success": False, "message": "전체 VEX 아카이브를 먼저 받아야 증분 동기화를 할 수 있습니다."}
        lock = _SyncLock(self._lock_path)
        if not lock.acquire(wait):
            return {"status": "busy", "success": False, "message": "다른 VEX 동기화가 진행 중입니다."}
        try:
            latest = self.get_latest_archive_name() if self.auto_archive else None
            if latest and vex_index.ARCHIVE_RE.match(latest) and latest != self.archive_name():
                try:
                    built = self._build_and_publish(latest, progress)
                    replay = built["replay"]
                    return {**replay, "rebuilt": latest,
                            "message": f"새 VEX 아카이브 {latest}로 인덱스를 다시 만들었습니다 · {replay.get('message', '')}"}
                except Exception as e:
                    print(f"VEX archive rebuild failed, keeping the current index: {e}")
            return self._incremental(self.index, progress, max_workers)
        finally:
            lock.release()

    def _incremental(self, index, progress=None, max_workers=8):
        """Caller holds the writer lock. Applies the feed to ``index`` (live or staged)."""
        report = progress or (lambda *_a, **_k: None)
        started = utcnow()
        meta = index.meta()
        try:
            checkpoint = datetime.datetime.fromisoformat(meta["checkpoint"])
        except (KeyError, ValueError):
            return self._record(index, started, {"status": "error", "success": False,
                                                 "message": "증분 기준 시각이 없어 동기화할 수 없습니다."})
        # The archive snapshot boundary is already conservative; the overlap is for feed checkpoints
        since = checkpoint - (DELTA_OVERLAP if meta.get("checkpoint_source") == "feed" else datetime.timedelta(0))
        report("Red Hat VEX 변경 목록(changes.csv, deletions.csv)을 확인하고 있습니다.")
        try:
            deletions, _ = self._rows_newer_than(self._fetch_index("deletions.csv"), since)
            changes, oldest_change = self._rows_newer_than(self._fetch_index("changes.csv"), since)
            if oldest_change is None or oldest_change > since:
                raise ValueError("changes.csv가 동기화 구간 전체를 포함하지 않습니다 (잘린 응답이거나 마지막 동기화가 너무 오래됨). "
                                 "전체 아카이브를 다시 받으세요.")
        except Exception as exc:
            return self._record(index, started, {"status": "error", "success": False,
                                                 "message": f"VEX 증분 목록을 확인하지 못했습니다: {exc}"})

        latest = {}
        for action, rows in (("delete", deletions), ("change", changes)):
            for path, ts in rows:
                if path not in latest or ts > latest[path][1]:
                    latest[path] = (action, ts)
        newest = max([checkpoint] + [ts for _a, ts in latest.values()])
        for path, stamp in index.pending().items():  # earlier failures are retried regardless of the checkpoint
            try:
                ts = datetime.datetime.fromisoformat(stamp)
            except (TypeError, ValueError):
                ts = checkpoint
            if DELTA_PATH_RE.match(path) and (path not in latest or ts > latest[path][1]):
                latest[path] = ("change", ts)

        pending_paths = set(index.pending())
        applied = index.applied()
        # Records at or before the window start can never match a row again (rows must be newer)
        stale_applied = [p for p, t in applied.items() if not _already_applied_after(t, since)]
        failed, gone, to_fetch, skipped = [], [], [], 0
        for path, (action, ts) in latest.items():
            if action != "delete":
                if path not in pending_paths and _already_applied(applied.get(path), ts):
                    skipped += 1  # this feed version is already stored (overlap replay)
                    continue
                to_fetch.append((path, ts))
                continue
            try:
                if self._is_gone_upstream(path):
                    gone.append(path)
                else:
                    to_fetch.append((path, ts))  # re-published after the deletion row
            except Exception as exc:
                failed.append((path, ts, str(exc)[:200]))

        replace, applied_now = [], {}
        total = len(to_fetch)
        report(f"변경된 VEX 문서 {total:,}개를 내려받습니다.", 0, total)
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(self._fetch_row, path): (path, ts) for path, ts in to_fetch}
            for done, future in enumerate(as_completed(futures), 1):
                path, ts = futures[future]
                try:
                    replace.append((cve_of(path), future.result()))
                    applied_now[path] = ts.astimezone(datetime.timezone.utc).isoformat()
                except Exception as exc:  # a listed change answering 404 is a failure, not a deletion
                    failed.append((path, ts, str(exc)[:200]))
                if done % 100 == 0 or done == total:
                    report(f"VEX 증분 동기화 · {done:,}/{total:,}개", done, total)

        new_checkpoint = max(newest, checkpoint)
        pending = {path: ts.isoformat() for path, ts, _e in failed}
        result = {
            "status": "partial" if failed else "success",
            "success": not failed,
            "changed": len(replace),
            "deleted": len(gone),
            "failed": len(failed),
            "failed_samples": [p for p, _t, _e in failed[:10]],
            "checkpoint_before": checkpoint.isoformat(),
            "checkpoint_after": new_checkpoint.isoformat(),
            "pending": len(pending),
            "skipped_already_applied": skipped,
            "message": (f"VEX 증분 동기화 완료: 변경 {len(replace):,}개, 삭제 {len(gone):,}개"
                        + (f", 이미 반영된 {skipped:,}개 건너뜀" if skipped else "")
                        + (f", 실패 {len(failed):,}개 (다음 동기화 때 다시 받음)" if failed else "")
                        + f" · 기준 시각 {new_checkpoint.strftime('%Y-%m-%d %H:%M UTC')}"),
        }
        meta_update = {"checkpoint": new_checkpoint.isoformat(), "checkpoint_source": "feed",
                       "last_run": started.isoformat(), "last_result": json.dumps(result, ensure_ascii=False),
                       "complete": "1"}
        if not failed:
            meta_update["last_success"] = started.isoformat()
        index.apply(replace=replace, delete=[cve_of(p) for p in gone], meta=meta_update, pending=pending,
                    applied=applied_now, unapplied=sorted(set(gone) | (set(stale_applied) - set(applied_now))))
        return result

    @staticmethod
    def _record(index, started, result):
        if index.exists():
            index.apply(meta={"last_run": started.isoformat(), "last_result": json.dumps(result, ensure_ascii=False)})
        return result

    # ------------------------------------------------------------ on-demand (no full archive)
    def fetch_documents(self, cve_ids, progress=None, max_workers=6):
        """Fetch individual CVE documents into the index. Returns {cve: "ok"|"not_found"|"error"}."""
        if self.offline or not cve_ids:
            return {cve: "error" for cve in cve_ids}
        results, rows = {}, []

        def fetch(cve):
            rel = cve_rel_path(cve)
            if not rel:
                return cve, "error", None
            try:
                return cve, "ok", self._fetch_row(rel)
            except FileNotFoundError:
                return cve, "not_found", None
            except Exception as e:  # network or parse failure: the CVE stays unverified
                print(f"Failed to fetch VEX for {cve}: {e}")
                return cve, "error", None

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for done, (cve, status, row) in enumerate(pool.map(fetch, cve_ids), 1):
                results[cve] = status
                if row is not None:
                    rows.append((cve, row))
                if progress:
                    progress(f"VEX 문서 확인 · {done:,}/{len(cve_ids):,}건", done, len(cve_ids))
        if rows:
            lock = _SyncLock(self._lock_path)
            if lock.acquire(wait=True, timeout=120):
                try:
                    self.index.ensure()
                    self.index.add_missing(rows)  # never overwrite a document a sync stored meanwhile
                finally:
                    lock.release()
            else:
                print("VEX index busy: fetched documents could not be stored; they stay unverified")
                for cve, _row in rows:
                    results[cve] = "error"
        return results


def _cli(argv):
    """python3 vex_manager.py sync|import <archive.tar.zst>|status  (VEX_DATA_DIR selects the data dir)."""
    manager = RedHatVEXManager(os.environ.get("VEX_DATA_DIR", "/var/lib/vex-scan-app/data/vex_db"),
                               offline=os.environ.get("VEX_OFFLINE_MODE", "0").lower() in ("1", "true", "yes"),
                               auto_archive=os.environ.get("VEX_ARCHIVE_AUTO_UPDATE", "1").lower() not in ("0", "false", "no"))
    show = lambda msg, *_a: print(msg, flush=True)  # noqa: E731
    if argv[:1] == ["import"] and len(argv) == 2:
        print(json.dumps(manager.import_archive(argv[1], progress=show), ensure_ascii=False, indent=1))
    elif argv[:1] == ["sync"]:
        result = manager.sync_updates(progress=show, wait=True) if manager.has_full_archive() \
            else manager.initialize_full_archive(progress=show)
        print(json.dumps(result, ensure_ascii=False, indent=1))
    elif argv[:1] == ["status"]:
        print(json.dumps(manager.read_sync_state(), ensure_ascii=False, indent=1))
    else:
        print(_cli.__doc__)
        return 2
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_cli(sys.argv[1:]))
