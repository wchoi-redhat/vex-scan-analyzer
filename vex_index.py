"""Compact local index of Red Hat CSAF VEX documents (replaces the ~24 GB extracted archive).

One SQLite row per CVE document; the row keeps document metadata and a zlib-compressed
*minimal* CSAF document with only what vex_classifier needs for RHEL 8/9/10:
  - product_name branches whose CPE is enterprise_linux:N or rhel_(eus|e4s|aus|tus):N.M
  - product_status entries for those products (resolved through product_tree.relationships)
  - remediations (all categories except vendor_fix) for those products
A row with an empty body still records that Red Hat published a document for the CVE.

The full archive is streamed (HTTP -> sha256 -> zstd -> tarfile "r|") straight into a new
index file; nothing is extracted to disk. Measured on the 2026-11-08 archive: ~105 MB for
77k documents, identical classification to the full documents (52,901 sample matches).
"""
import datetime
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tarfile
import zlib

from vex_classifier import _product_names, _relationship_map, _resolve

INDEX_SCHEMA = "1"
DB_NAME = "vex-index.db"
DOC_RE = re.compile(r"(?:^|/)(\d{4})/(cve-\d{4}-\d{4,})\.json$")
ARCHIVE_RE = re.compile(r"^csaf_vex_(\d{4}-\d{2}-\d{2})\.tar\.zst$")
RHEL_CPE_RE = re.compile(r"^cpe:/[ao]:redhat:(?:enterprise_linux|rhel_(?:eus|e4s|aus|tus)):(?:8|9|10)(?:[.:]|$)")
MAX_DOC_BYTES = 512 * 1024 * 1024
SNAPSHOT_MARGIN = datetime.timedelta(hours=1)
ARCHIVE_MARGIN = datetime.timedelta(days=2)
SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE doc (cve TEXT PRIMARY KEY, title TEXT, severity TEXT, released TEXT, body BLOB) WITHOUT ROWID;
CREATE TABLE pending (path TEXT PRIMARY KEY, since TEXT);
CREATE TABLE applied (path TEXT PRIMARY KEY, ts TEXT) WITHOUT ROWID;
"""
# Feed timestamp of the changes.csv row whose document version is stored, per path; lets the
# incremental skip overlap rows that were already applied. Older indexes get it on first write.
APPLIED_DDL = "CREATE TABLE IF NOT EXISTS applied (path TEXT PRIMARY KEY, ts TEXT) WITHOUT ROWID"


def cve_of(rel_path):
    """'2026/cve-2026-1234.json' -> 'CVE-2026-1234'."""
    return os.path.basename(rel_path)[:-5].upper()


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


# ------------------------------------------------------------------ extract / reconstruct

def extract(document):
    """Full CSAF document -> (title, severity, released, compressed minimal body or None)."""
    meta = document.get("document") or {}
    title = meta.get("title")
    severity = (meta.get("aggregate_severity") or {}).get("text")
    released = (meta.get("tracking") or {}).get("current_release_date")
    products = {pid: v for pid, v in _product_names(document).items() if RHEL_CPE_RE.match(v[1] or "")}
    if not products:
        return title, severity, released, None
    relationships = _relationship_map(document)
    status = {}
    remediations = []
    for vuln in document.get("vulnerabilities") or []:
        for state, entries in (vuln.get("product_status") or {}).items():
            for entry in entries or []:
                pid, component = _resolve(entry, relationships)
                if pid in products and component:
                    status.setdefault(state, set()).add((pid, component))
        for remediation in vuln.get("remediations") or []:
            if remediation.get("category") == "vendor_fix":
                continue
            ids = set()
            for entry in remediation.get("product_ids") or []:
                pid, component = _resolve(entry, relationships)
                if pid in products and component:
                    ids.add((pid, component))
            if ids:
                remediations.append([remediation.get("category") or "", remediation.get("details") or "", sorted(ids)])
    if not status and not remediations:
        return title, severity, released, None
    body = {
        "products": [[pid, name, cpe] for pid, (name, cpe) in sorted(products.items())],
        "status": {state: sorted(pairs) for state, pairs in status.items()},
        "remediations": remediations,
    }
    return title, severity, released, zlib.compress(json.dumps(body, separators=(",", ":")).encode(), 6)


def reconstruct(title, severity, body):
    """Minimal body -> CSAF-shaped dict for vex_classifier (relationships keep (pid, component) exact)."""
    data = json.loads(zlib.decompress(body)) if body else {"products": [], "status": {}, "remediations": []}
    relationships, ids = [], {}

    def ref(pid, component):
        key = (pid, component)
        if key not in ids:
            ids[key] = f"R{len(ids)}"
            relationships.append({"full_product_name": {"product_id": ids[key]},
                                  "product_reference": component, "relates_to_product_reference": pid})
        return ids[key]

    status = {state: [ref(pid, comp) for pid, comp in pairs] for state, pairs in data["status"].items()}
    remediations = [{"category": category, "details": details, "product_ids": [ref(pid, comp) for pid, comp in pairs]}
                    for category, details, pairs in data["remediations"]]
    return {
        "document": {"title": title, "aggregate_severity": {"text": severity}},
        "product_tree": {
            "branches": [{"category": "product_name", "name": name,
                          "product": {"product_id": pid, "name": name, "product_identification_helper": {"cpe": cpe}}}
                         for pid, name, cpe in data["products"]],
            "relationships": relationships,
        },
        "vulnerabilities": [{"product_status": status, "remediations": remediations}],
    }


# ------------------------------------------------------------------ index file

class VexIndex:
    """Read side plus transactional writes. All writers must hold the VEX writer lock."""

    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.path = os.path.join(base_dir, DB_NAME)

    def exists(self):
        return os.path.isfile(self.path)

    def _connect(self, readonly=True):
        if readonly:
            return sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=30)
        return sqlite3.connect(self.path, timeout=30)

    def meta(self):
        if not self.exists():
            return {}
        try:
            db = self._connect()
            try:
                return dict(db.execute("SELECT key, value FROM meta"))
            finally:
                db.close()
        except sqlite3.Error:
            return {}

    def usable(self):
        return self.meta().get("index_schema") == INDEX_SCHEMA

    def reader(self):
        """A read-only snapshot connection for one analysis (keeps working across a publish)."""
        return IndexReader(self._connect()) if self.usable() else None

    def ensure(self):
        """Create an empty (on-demand) index when none exists."""
        if self.exists():
            return
        os.makedirs(self.base_dir, exist_ok=True)
        db = sqlite3.connect(self.path)
        try:
            db.executescript(SCHEMA)
            set_meta(db, index_schema=INDEX_SCHEMA, complete="0", created=utcnow().isoformat())
            db.commit()
        finally:
            db.close()

    def apply(self, replace=(), delete=(), meta=None, pending=None, applied=None, unapplied=()):
        """One transaction: replace docs [(cve, row)], delete CVEs, update meta, replace the pending set,
        record applied feed timestamps {path: ts} and forget paths in ``unapplied``."""
        db = self._connect(readonly=False)
        try:
            with db:
                db.execute(APPLIED_DDL)
                db.executemany("INSERT OR REPLACE INTO doc VALUES (?,?,?,?,?)", [(cve, *row) for cve, row in replace])
                db.executemany("DELETE FROM doc WHERE cve = ?", [(cve,) for cve in delete])
                if applied:
                    db.executemany("INSERT OR REPLACE INTO applied VALUES (?, ?)", sorted(applied.items()))
                if unapplied:
                    db.executemany("DELETE FROM applied WHERE path = ?", [(p,) for p in unapplied])
                if pending is not None:
                    db.execute("DELETE FROM pending")
                    db.executemany("INSERT INTO pending VALUES (?, ?)", sorted(pending.items()))
                if meta:
                    set_meta(db, **meta)
        finally:
            db.close()

    def add_missing(self, rows):
        """Insert documents only for CVEs not yet in the index (on-demand cache)."""
        db = self._connect(readonly=False)
        try:
            with db:
                db.executemany("INSERT OR IGNORE INTO doc VALUES (?,?,?,?,?)", [(cve, *row) for cve, row in rows])
        finally:
            db.close()

    def applied(self):
        """{path: feed timestamp} of document versions already applied by the incremental."""
        if not self.exists():
            return {}
        db = self._connect()
        try:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='applied'").fetchone():
                return {}
            return dict(db.execute("SELECT path, ts FROM applied"))
        finally:
            db.close()

    def pending(self):
        if not self.exists():
            return {}
        db = self._connect()
        try:
            return dict(db.execute("SELECT path, since FROM pending"))
        finally:
            db.close()

    def stats(self):
        if not self.exists():
            return {}
        db = self._connect()
        try:
            return {"documents": db.execute("SELECT count(*) FROM doc").fetchone()[0],
                    "size_mb": round(os.path.getsize(self.path) / 1e6, 1)}
        finally:
            db.close()

    def backup_to(self, target_path):
        """Consistent copy (SQLite backup API) for offline bundles."""
        src = self._connect()
        dst = sqlite3.connect(target_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()


class IndexReader:
    """Read-only view bound to one index generation (an os.replace publish does not affect it)."""

    def __init__(self, db):
        self.db = db
        meta = dict(db.execute("SELECT key, value FROM meta"))
        self.complete = bool(meta.get("archive")) and meta.get("complete") == "1"
        self.has_archive = bool(meta.get("archive"))

    def lookup(self, cve):
        """('pending', None) | ('present', csaf_dict) | ('missing', None)."""
        rel = f"{cve[4:8]}/{cve.lower()}.json"
        if self.db.execute("SELECT 1 FROM pending WHERE path = ?", (rel,)).fetchone():
            return "pending", None
        row = self.db.execute("SELECT title, severity, body FROM doc WHERE cve = ?", (cve,)).fetchone()
        if row is None:
            return "missing", None
        return "present", reconstruct(*row)

    def has(self, cve):
        return self.db.execute("SELECT 1 FROM doc WHERE cve = ?", (cve,)).fetchone() is not None

    def close(self):
        self.db.close()


def set_meta(db, **values):
    db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", [(k, str(v)) for k, v in values.items()])


# ------------------------------------------------------------------ streamed full build

class _HashingReader:
    """Wraps the compressed source; hashes every byte that is read."""

    def __init__(self, raw):
        self.raw = raw
        self.digest = hashlib.sha256()
        self.size = 0

    def read(self, size=-1):
        data = self.raw.read(size)
        if data:
            self.digest.update(data)
            self.size += len(data)
        return data

    def drain(self):
        while self.read(1024 * 1024):
            pass


def build_staged(base_dir, raw_stream, archive_name, expected_sha256=None, progress=None):
    """Stream a full archive into a new index file under base_dir/.build-*/; returns (path, info).

    Nothing is published here: the caller replays the incremental feed into the staged
    file and then calls publish(). On any error the staged directory is removed.
    """
    import zstandard

    match = ARCHIVE_RE.match(archive_name or "")
    if not match:
        raise ValueError(f"unexpected VEX archive name: {archive_name!r}")
    os.makedirs(base_dir, exist_ok=True)
    for stale in os.listdir(base_dir):
        if stale.startswith(".build-"):
            shutil.rmtree(os.path.join(base_dir, stale), ignore_errors=True)
    build_dir = os.path.join(base_dir, f".build-{os.getpid()}-{os.urandom(3).hex()}")
    os.makedirs(build_dir)
    path = os.path.join(build_dir, DB_NAME)
    report = progress or (lambda *_a, **_k: None)
    hashing = _HashingReader(raw_stream)
    db = None
    try:
        db = sqlite3.connect(path)
        db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + SCHEMA)
        documents, batch, mtimes = 0, [], []
        reader = zstandard.ZstdDecompressor().stream_reader(hashing, read_across_frames=True)
        with tarfile.open(fileobj=reader, mode="r|") as tar:
            for member in tar:
                found = DOC_RE.search(member.name)
                if not member.isfile() or not found:
                    continue
                if member.size > MAX_DOC_BYTES:
                    raise ValueError(f"{member.name} is larger than {MAX_DOC_BYTES} bytes")
                document = json.load(tar.extractfile(member))
                batch.append((found.group(2).upper(), *extract(document)))
                del document
                mtimes.append(member.mtime)
                documents += 1
                if len(batch) >= 1000:
                    db.executemany("INSERT OR REPLACE INTO doc VALUES (?,?,?,?,?)", batch)
                    batch.clear()
                    report(f"VEX 아카이브 인덱싱 · 문서 {documents:,}개", documents, None)
        db.executemany("INSERT OR REPLACE INTO doc VALUES (?,?,?,?,?)", batch)
        # tarfile stops at the end-of-archive marker: read the rest so the hash covers every byte
        while reader.read(1024 * 1024):
            pass
        hashing.drain()
        actual = hashing.digest.hexdigest()
        if expected_sha256 and actual != expected_sha256.lower():
            raise ValueError(f"VEX archive sha256 mismatch ({actual} != {expected_sha256})")
        if documents == 0:
            raise ValueError("VEX archive contained no CVE documents")
        archive_day = datetime.datetime.fromisoformat(match.group(1)).replace(tzinfo=datetime.timezone.utc)
        checkpoint, snapshot = snapshot_checkpoint(mtimes, archive_day)
        db.execute("PRAGMA journal_mode=DELETE")
        set_meta(db, index_schema=INDEX_SCHEMA, archive=archive_name, sha256=actual,
                 sha256_verified="1" if expected_sha256 else "0", documents=documents,
                 snapshot=snapshot.isoformat() if snapshot else "", checkpoint=checkpoint.isoformat(),
                 checkpoint_source="archive", built=utcnow().isoformat(), complete="0")
        db.commit()
        db.close()
        _fsync(path)
        return path, {"archive": archive_name, "documents": documents, "sha256": actual,
                      "snapshot": snapshot.isoformat() if snapshot else None, "checkpoint": checkpoint.isoformat()}
    except BaseException:
        if db is not None:
            try:
                db.close()
            except sqlite3.Error:
                pass
        shutil.rmtree(build_dir, ignore_errors=True)
        raise


def snapshot_checkpoint(mtimes, archive_day):
    """Archive members carry the snapshot time; use it (minus a margin) when it is plausible.

    Uses the *oldest* member time so documents changed shortly before the snapshot are replayed.
    """
    snapshot = None
    valid = [t for t in mtimes if t and t > 0]
    if valid and len(valid) == len(mtimes):
        try:
            snapshot = datetime.datetime.fromtimestamp(min(valid), datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            snapshot = None
    if snapshot and archive_day - datetime.timedelta(days=30) <= snapshot <= utcnow():
        return snapshot - SNAPSHOT_MARGIN, snapshot
    return archive_day - ARCHIVE_MARGIN, None


def publish(base_dir, staged_path):
    """Atomically replace the live index; keep the previous generation for rollback."""
    target = os.path.join(base_dir, DB_NAME)
    if os.path.exists(target):
        shutil.copy2(target, target + ".prev.tmp")
        os.replace(target + ".prev.tmp", target + ".prev")
    os.replace(staged_path, target)
    _fsync_dir(base_dir)
    shutil.rmtree(os.path.dirname(staged_path), ignore_errors=True)


def _fsync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
