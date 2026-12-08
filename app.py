import os
import json
import subprocess
import datetime
import re
import threading
from collections import Counter
import time
from flask import Flask, g, render_template, request, jsonify
import ansible_runner
from vex_manager import RedHatVEXManager, CVE_ID_RE
from rpmvercmp import compare_evr, split_evr
from vex_classifier import CATEGORY_ORDER, GROUP_OF, Target, build_index, classify, evr_text

app = Flask(__name__)

# Default data directories (host direct install)
SBOM_DIR = os.environ.get("SBOM_DIR", "/var/lib/vex-scan-app/data/sbom")
VEX_DATA_DIR = os.environ.get("VEX_DATA_DIR", "/var/lib/vex-scan-app/data/vex_db")
GRYPE_IMAGE = os.environ.get("GRYPE_IMAGE", "registry.redhat.io/hi/grype:latest")
OFFLINE_MODE = os.environ.get("VEX_OFFLINE_MODE", "0").lower() in ("1", "true", "yes")
# Product stream of the scanned hosts: mainline (default) | eus | e4s | aus
RHEL_STREAM = os.environ.get("RHEL_STREAM", "mainline").lower()
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
SBOM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,250}\.json$")
OFFLINE_MANIFEST = os.environ.get("VEX_OFFLINE_MANIFEST", "/var/lib/vex-scan-app/data/offline-bundle.json")

# Automatic incremental VEX sync (online mode, after a full archive was synced once)
VEX_AUTO_SYNC_HOURS = float(os.environ.get("VEX_AUTO_SYNC_HOURS", "6"))
VEX_SYNC_MAX_AGE_MIN = float(os.environ.get("VEX_SYNC_MAX_AGE_MIN", "60"))
PRE_ANALYSIS_SYNC_WAIT = float(os.environ.get("VEX_PRE_ANALYSIS_SYNC_WAIT", "120"))

# Initialize Local VEX Sync Manager
# Weekly Red Hat snapshot (archive_latest.txt) check and rebuild; turn off for limited/air-gapped sites
VEX_ARCHIVE_AUTO_UPDATE = os.environ.get("VEX_ARCHIVE_AUTO_UPDATE", "1").lower() not in ("0", "false", "no")
vex_manager = RedHatVEXManager(data_dir=VEX_DATA_DIR, offline=OFFLINE_MODE, auto_archive=VEX_ARCHIVE_AUTO_UPDATE)


def vex_sync_due():
    """True when an online delta sync should run before using the local VEX copy."""
    if OFFLINE_MODE or VEX_SYNC_MAX_AGE_MIN <= 0 or not vex_manager.has_full_archive():
        return False
    last = vex_manager.last_successful_sync()
    if last is None:
        return True
    age = datetime.datetime.now(datetime.timezone.utc) - last
    return age.total_seconds() > VEX_SYNC_MAX_AGE_MIN * 60


def _auto_sync_loop():
    time.sleep(30)
    while True:
        if vex_manager.has_full_archive():
            result = vex_manager.sync_updates()
            print(f"[auto VEX sync] {result.get('status')}: {result.get('message')}")
        time.sleep(VEX_AUTO_SYNC_HOURS * 3600)


if not OFFLINE_MODE and VEX_AUTO_SYNC_HOURS > 0 and os.environ.get("VEX_AUTO_SYNC_THREAD", "1") == "1":
    threading.Thread(target=_auto_sync_loop, name="vex-auto-sync", daemon=True).start()

# Ensure directories exist
os.makedirs(SBOM_DIR, exist_ok=True)
os.makedirs(VEX_DATA_DIR, exist_ok=True)

# Progress is kept per analysis; file events are bounded and old entries expire.
analysis_progress = {}
progress_lock = threading.Lock()


def set_analysis_progress(progress_id, message, current=None, total=None, done=False):
    if not progress_id:
        return
    with progress_lock:
        entry = analysis_progress.get(progress_id)
        if entry is not None:
            entry.update(message=message, current=current, total=total,
                         done=done, updated_at=time.time())


def record_analysis_file_change(progress_id, action, path):
    if not progress_id:
        return
    with progress_lock:
        entry = analysis_progress.get(progress_id)
        if entry is None:
            return
        entry["last_seq"] += 1
        entry["events"].append({
            "seq": entry["last_seq"],
            "action": action,
            "path": path,
            "timestamp": time.time(),
        })
        entry["events"] = entry["events"][-500:]
        entry["updated_at"] = time.time()


@app.route("/api/analyze-progress/<progress_id>")
def get_analysis_progress(progress_id):
    since = max(0, request.args.get("since", 0, type=int))
    with progress_lock:
        entry = analysis_progress.get(progress_id)
        if entry is None:
            return jsonify({"error": "Analysis progress not found"}), 404
        status = entry.copy()
        status["events"] = [event for event in entry["events"] if event["seq"] > since]
    status["elapsed_seconds"] = int(time.time() - status["started_at"])
    response = jsonify(status)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.after_request
def finish_analysis_progress(response):
    progress_id = getattr(g, "progress_id", None)
    if request.endpoint == "analyze" and progress_id:
        if response.status_code >= 400:
            error = (response.get_json(silent=True) or {}).get("error", "분석 실패")
            set_analysis_progress(progress_id, f"분석 오류 · {error}", done=True)
        else:
            set_analysis_progress(progress_id, "분석 완료 · 결과를 화면에 표시합니다.", done=True)
    return response

@app.route("/")
def index():
    sbom_files = []
    if os.path.exists(SBOM_DIR):
        sbom_files = [f for f in os.listdir(SBOM_DIR) if f.endswith("-sbom.json") or f.endswith(".json")]
        # Exclude meta files from SBOM list
        sbom_files = [f for f in sbom_files if not f.endswith("-meta.json")]
    offline_bundle = {}
    if OFFLINE_MODE and os.path.exists(OFFLINE_MANIFEST):
        try:
            with open(OFFLINE_MANIFEST, encoding="utf-8") as manifest:
                offline_bundle = json.load(manifest)
        except (OSError, ValueError):
            pass
    vex_archive_name = vex_manager.archive_name()
    return render_template("index.html", sbom_files=sbom_files,
                           offline_mode=OFFLINE_MODE, offline_bundle=offline_bundle,
                           vex_archive_name=vex_archive_name, vex_sync=vex_sync_status())

@app.route("/api/report/html", methods=["POST"])
def generate_html_report():
    """Generate a clean, printable HTML report from analysis data"""
    data = request.json
    if not data:
        return "Missing data", 400

    # Add current timestamp
    data['generated_at'] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return render_template("report_template.html", **data)

@app.route("/api/sync-vex", methods=["POST"])
def sync_vex():
    """VEX 데이터베이스 동기화 실행

    - 최초 실행 시: 전체 아카이브를 스트림으로 읽어 로컬 VEX 인덱스(약 100MB) 구축 + 증분 반영
    - 공간 부족 시(1GiB 미만): 온디맨드 모드로 전환 안내
    - 인덱스가 있으면: 새 아카이브면 재구축, 아니면 증분 동기화 (changes.csv / deletions.csv)
    """
    if OFFLINE_MODE:
        return jsonify({"status": "offline", "message": "오프라인 모드에서는 동기화 서버에 접속하지 않습니다. 연결된 환경에서 준비한 VEX 번들을 가져오세요."}), 409
    if not vex_manager.has_full_archive():
        # 최초 실행: 전체 아카이브 다운로드 시도
        result = vex_manager.initialize_full_archive()
        if result.get("success"):
            msg = result.get("message", "Full VEX archive successfully downloaded and unpacked.")
            return jsonify({"status": "success", "message": msg, "mode": "full_archive"})
        else:
            # 공간 부족 등의 이유로 실패
            reason = result.get("reason", "unknown")
            msg = result.get("message", "Failed to download full archive.")
            if reason == "insufficient_space":
                free_gb = result.get("free_gb", 0)
                required_gb = result.get("required_gb", 25)
                return jsonify({
                    "status": "insufficient_space",
                    "message": msg,
                    "mode": "on_demand",
                    "free_gb": free_gb,
                    "required_gb": required_gb
                }), 400
            return jsonify({"status": "busy" if reason == "busy" else "error", "message": msg}), 409 if reason == "busy" else 500
    else:
        # 이미 아카이브가 있으면 체크포인트 이후 변경분만 증분 동기화
        result = vex_manager.sync_updates()
        result["mode"] = "delta_sync"
        code = {"success": 200, "partial": 207, "busy": 409}.get(result["status"], 502)
        return jsonify(result), code

@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.json or {}
    progress_id = data.get("progress_id")
    if isinstance(progress_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{8,64}", progress_id):
        with progress_lock:
            now = time.time()
            for old_id in list(analysis_progress):
                if now - analysis_progress[old_id]["updated_at"] > 3600:
                    del analysis_progress[old_id]
            analysis_progress[progress_id] = {
                "message": "분석 요청을 확인하고 있습니다.",
                "current": None, "total": None, "done": False,
                "started_at": now, "updated_at": now,
                "last_seq": 0, "events": [],
            }
        g.progress_id = progress_id
    else:
        progress_id = None
    target_host = data.get("host")
    sbom_file = data.get("sbom_file")
    run_ansible = data.get("run_ansible", True)
    vex_only = bool(data.get("vex_only", data.get("filter_os_only", True)))

    if not target_host and not sbom_file:
        return jsonify({"error": "Host or sbom_file is required"}), 400
    if target_host and (not isinstance(target_host, str) or not HOST_RE.match(target_host)):
        return jsonify({"error": "Invalid host name"}), 400

    if not sbom_file and target_host:
        sbom_file = f"{target_host}-sbom.json"
    if not isinstance(sbom_file, str) or not SBOM_NAME_RE.match(sbom_file) or ".." in sbom_file:
        return jsonify({"error": "Invalid SBOM file name"}), 400

    # Metadata always belongs to the same host as the SBOM; never guess another file.
    meta_path = os.path.join(SBOM_DIR, sbom_file[:-len("-sbom.json")] + "-meta.json") if sbom_file.endswith("-sbom.json") else None

    # 1. Run Ansible Playbook to collect SBOM & target OS metadata
    if run_ansible and target_host:
        set_analysis_progress(progress_id, "대상 서버의 OS 정보와 RPM DB를 수집하고 있습니다.")

        def on_ansible_event(event):
            if event.get("event") == "playbook_on_task_start":
                task = event.get("event_data", {}).get("task", "작업 진행 중")
                set_analysis_progress(progress_id, f"SBOM 수집 · {task}")
            return True

        # App root directory (containing ansible/ directory)
        app_root = os.path.dirname(os.path.abspath(__file__))
        playbook_path = os.path.join(app_root, "ansible", "collect_sbom.yml")
        ansible_data_dir = os.path.join(app_root, "ansible_run")
        os.makedirs(ansible_data_dir, exist_ok=True)

        result = ansible_runner.run(
            event_handler=on_ansible_event,
            private_data_dir=ansible_data_dir,
            playbook=playbook_path,
            inventory={
                "target_rhel": {
                    "hosts": {
                        target_host: {
                            "ansible_host": target_host,
                            "ansible_user": os.environ.get("TARGET_SSH_USER", "redhat"),
                            "ansible_ssh_private_key_file": os.environ.get(
                                "TARGET_SSH_PRIVATE_KEY", "/home/redhat/.ssh/id_ed25519"
                            )
                        }
                    }
                }
            },
            extravars={
                "analysis_node_ip": "127.0.0.1",
                "analysis_path": SBOM_DIR + "/",
                "offline_mode": OFFLINE_MODE,
            }
        )

        if result.rc != 0:
            return jsonify({
                "error": "SBOM & OS fact collection via Ansible failed",
                "details": str(result.stats)
            }), 500

    # 2. Load target OS metadata written by the playbook next to the SBOM
    set_analysis_progress(progress_id, "SBOM과 대상 OS 메타데이터를 확인하고 있습니다.")
    target_os = {
        "distribution": "RedHat",
        "os_version": "9",
        "os_major": "9",
        "architecture": "x86_64",
        "kernel": "unknown"
    }
    meta_loaded = False
    if meta_path and os.path.exists(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            if isinstance(meta, dict):
                target_os.update({k: str(v) for k, v in meta.items() if isinstance(v, (str, int, float))})
                meta_loaded = True
        except (OSError, ValueError) as e:
            print(f"Failed to read target OS metadata: {e}")

    # 3. Run grype via Podman with target distro constraint
    sbom_path = os.path.join(SBOM_DIR, sbom_file)
    if not os.path.exists(sbom_path):
        return jsonify({"error": f"SBOM file not found: {sbom_file}"}), 404
    os_inferred = False
    if not meta_loaded:
        # No companion metadata (e.g. a manually supplied SBOM): infer the OS from the SBOM itself
        inferred = infer_os_from_sbom(sbom_path)
        if inferred:
            target_os.update(inferred)
            os_inferred = True
    if run_ansible and target_host:
        record_analysis_file_change(progress_id, "SBOM 저장", sbom_path)
        if meta_loaded:
            record_analysis_file_change(progress_id, "OS 메타데이터 저장", meta_path)

    distro_arg = f"rhel:{target_os.get('os_major', '9')}"
    set_analysis_progress(progress_id, f"RHHI Grype로 {sbom_file}을 분석 중입니다 ({distro_arg}).")
    grype_cmd = [
        "podman", "run", "--rm",
        "--log-driver=none",  # grype prints the whole JSON report; never copy it into the journal
        *(["--network=none"] if OFFLINE_MODE else []),
        "--pull=never" if OFFLINE_MODE else "--pull=missing",
        "-v", f"{SBOM_DIR}:/sbom:ro,z",
        "-v", "vex-scan-grype-db:/cache:U",
        "-e", "GRYPE_DB_CACHE_DIR=/cache",
        *(["-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_DB_VALIDATE_AGE=false", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false"] if OFFLINE_MODE else []),
        GRYPE_IMAGE,
        f"sbom:/sbom/{sbom_file}",
        "--distro", distro_arg,
        "--output", "json"
    ]

    try:
        proc = subprocess.run(grype_cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            return jsonify({
                "error": "Grype analysis failed",
                "stderr": proc.stderr[-4000:]
            }), 500
        vuln_report = json.loads(proc.stdout)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Grype analysis timed out"}), 500
    except json.JSONDecodeError:
        return jsonify({"error": "Failed to parse grype output", "output": proc.stdout[:2000]}), 500

    grype_db_built = read_grype_db_built()

    # 4. Refresh the local VEX copy first when it is stale and we are online
    sync_result = None
    if vex_sync_due():
        set_analysis_progress(progress_id, "로컬 VEX가 오래되어 Red Hat VEX 증분 동기화를 먼저 실행합니다.")
        holder = {}

        def run_sync():
            holder["result"] = vex_manager.sync_updates(
                progress=lambda msg, cur=None, tot=None: set_analysis_progress(progress_id, msg, current=cur, total=tot),
                wait=True,
            )
        worker = threading.Thread(target=run_sync, name="vex-pre-analysis-sync", daemon=True)
        worker.start()
        worker.join(PRE_ANALYSIS_SYNC_WAIT)
        # Never block the analysis for long: continue with the current data if the sync is slow
        sync_result = holder.get("result") or {
            "status": "running", "success": False,
            "message": f"VEX 증분 동기화가 {int(PRE_ANALYSIS_SYNC_WAIT)}초 안에 끝나지 않아 현재 로컬 데이터로 분석합니다 (동기화는 백그라운드에서 계속됨).",
        }
        set_analysis_progress(progress_id, sync_result.get("message", "VEX 동기화 확인 완료"))

    # 5. Make sure every CVE has a Red Hat VEX verdict source
    raw_matches = vuln_report.get("matches", [])
    total_matches = len(raw_matches)
    set_analysis_progress(progress_id, f"Grype 분석 완료 · {total_matches:,}건의 CVE 매치를 Red Hat VEX와 대조합니다.")
    cve_ids = {(m.get("vulnerability") or {}).get("id", "") for m in raw_matches}
    cve_ids = {c for c in cve_ids if CVE_ID_RE.match(c)}
    reader = vex_manager.reader()
    # Completeness of the generation this reader is bound to (not of a newer published file)
    complete = bool(reader and reader.complete)
    full_archive = bool(reader and reader.has_archive)
    absent_cves = set()        # Red Hat publishes no VEX document (confirmed by a 404)
    missing_cves = [c for c in cve_ids if reader is None or not reader.has(c)]
    if complete:
        # The index mirrors every published document (archive + replayed feed)
        set_analysis_progress(
            progress_id,
            f"로컬 VEX 인덱스 사용 · 고유 CVE {len(cve_ids):,}개 중 문서가 없는 {len(missing_cves):,}개는 Red Hat 미발행으로 분류합니다.",
        )
    elif missing_cves and not OFFLINE_MODE:
        set_analysis_progress(progress_id, f"VEX 문서 {len(missing_cves):,}건을 최대 6개씩 병렬로 확인합니다.",
                              current=0, total=len(missing_cves))
        fetched = vex_manager.fetch_documents(
            missing_cves,
            progress=lambda msg, cur=None, tot=None: set_analysis_progress(progress_id, msg, current=cur, total=tot),
        )
        absent_cves = {c for c, status in fetched.items() if status == "not_found"}
        record_analysis_file_change(progress_id, "VEX 인덱스 갱신",
                                    f"{sum(1 for s in fetched.values() if s == 'ok'):,}개 문서 추가")
        if reader is not None:
            reader.close()
        reader = vex_manager.reader()
        complete = bool(reader and reader.complete)

    # 6. Classify every Grype match against the Red Hat VEX statement of the target stream
    target = Target.from_os(target_os, stream=RHEL_STREAM)
    doc_states = {}
    vex_meta = {}
    rows = []
    for index, match in enumerate(raw_matches, 1):
        vuln = match.get("vulnerability") or {}
        cve_id = vuln.get("id", "")
        if index % 500 == 0 or index == total_matches:
            set_analysis_progress(progress_id, f"VEX 대조 · {index:,}/{total_matches:,}건", current=index, total=total_matches)

        if cve_id not in doc_states:
            state, doc = reader.lookup(cve_id) if reader is not None and CVE_ID_RE.match(cve_id) else ("missing", None)
            if state == "present":
                doc_states[cve_id] = build_index(doc, target)
                document = doc.get("document") or {}
                vex_meta[cve_id] = {
                    "title": document.get("title"),
                    "severity": (document.get("aggregate_severity") or {}).get("text"),
                }
            elif state == "pending":
                doc_states[cve_id] = {"missing": "pending"}
            elif complete or cve_id in absent_cves:
                doc_states[cve_id] = {"missing": "absent"}
            else:
                doc_states[cve_id] = {"missing": "unverified"}

        verdict = classify(match, doc_states[cve_id], target)
        fix = vuln.get("fix") or {}
        grype_fixed = (fix.get("versions") or [None])[0] if fix.get("state") == "fixed" else None
        # Grype reports source-package fix versions (also for subpackages), so compare
        # against the VEX source build; fall back to the binary build of the same version.
        basis = verdict.get("source_fixed_evr")
        if basis is None and verdict["fixed_evr"] and grype_fixed and \
                split_evr(grype_fixed)[1] == verdict["fixed_evr"][1]:
            basis = verdict["fixed_evr"]
        grype_newer_fix = bool(grype_fixed and basis and compare_evr(split_evr(grype_fixed), basis) > 0)
        rows.append({
            "cve": cve_id,
            "pkg": verdict["pkg"]["name"],
            "src": verdict["pkg"]["source"],
            "installed": verdict["pkg"]["installed"],
            "fixed": evr_text(verdict["fixed_evr"]),
            "fixed_is_source": verdict.get("fixed_is_source", False),
            "grype_fix_state": fix.get("state") or "unknown",
            "grype_fixed": grype_fixed,
            "grype_newer_fix": grype_newer_fix,
            "severity": (vex_meta.get(cve_id) or {}).get("severity") or vuln.get("severity") or "Unknown",
            "category": verdict["category"],
            "group": GROUP_OF[verdict["category"]],
            "reason": verdict["reason"],
        })

    if reader is not None:
        reader.close()

    # 7. Summaries, package update plan, out-of-scope packages
    set_analysis_progress(progress_id, "패키지별 패치 대상과 분류 결과를 계산하고 있습니다.")
    summary = build_classification_summary(rows)
    package_updates = build_package_updates(rows)
    out_of_scope = find_non_redhat_packages(sbom_path)

    report_rows = [r for r in rows if r["group"] == "A"] if vex_only else rows
    set_analysis_progress(progress_id, "분석 결과를 화면으로 전송하고 있습니다.")
    return jsonify({
        "host": target_host or "manual",
        "sbom_file": sbom_file,
        "target_os": target_os,
        "target_stream": target.describe(),
        "metadata_found": meta_loaded,
        "os_inferred_from_sbom": os_inferred,
        "vex_source": ("vex_index" if complete else "vex_index_incomplete") if full_archive
                      else ("offline_cache" if OFFLINE_MODE else "on_demand"),
        "vex_archive": read_vex_archive_name(),
        "vex_sync": vex_sync_status(sync_result),
        "data_freshness": data_freshness(grype_db_built),
        "classification": summary,
        "package_updates": package_updates,
        "out_of_scope_packages": out_of_scope,
        "vex_only": vex_only,
        "vulnerabilities": report_rows,
    })


def read_grype_db_built():
    """Build time of the Grype vulnerability DB in the cache volume (ISO string or None)."""
    cmd = ["podman", "run", "--rm", "--log-driver=none", "--pull=never", "--network=none",
           "-v", "vex-scan-grype-db:/cache:U", "-e", "GRYPE_DB_CACHE_DIR=/cache",
           "-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
           GRYPE_IMAGE, "db", "status", "-o", "json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return json.loads(proc.stdout).get("built") if proc.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None


def _parse_ts(value):
    if not value:
        return None
    try:
        ts = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=datetime.timezone.utc)


def data_freshness(grype_db_built):
    """Compare when each data source was last current.

    VEX is current up to the delta-sync checkpoint, or the archive date when no
    delta sync has run (or the offline bundle creation time). "vex_older" is only
    reported when that time really is earlier than the Grype DB build time.
    """
    state = vex_manager.read_sync_state()
    vex_time = _parse_ts(state.get("checkpoint"))
    vex_basis = "delta_checkpoint" if vex_time else None
    if vex_time is None:
        match = re.search(r"(\d{4}-\d{2}-\d{2})", read_vex_archive_name() or "")
        if match:
            vex_time, vex_basis = _parse_ts(match.group(1)), "archive_date"
    # (An offline bundle's creation time says nothing about the age of its VEX
    #  documents, so without a checkpoint or archive date freshness is unknown.)
    grype_time = _parse_ts(grype_db_built)
    vex_older = bool(vex_time and grype_time and vex_time < grype_time)
    utc = datetime.timezone.utc
    return {
        "grype_db_built": grype_time.astimezone(utc).isoformat() if grype_time else None,
        "vex_data_time": vex_time.astimezone(utc).isoformat() if vex_time else None,
        "vex_basis": vex_basis,
        "vex_older": vex_older,
        "comparable": bool(vex_time and grype_time),
        # Documents that failed to sync are older than the checkpoint suggests
        "vex_pending": len(state.get("pending") or {}),
    }


def vex_sync_status(sync_result=None):
    state = vex_manager.read_sync_state()
    last = state.get("last_result") or {}
    return {
        "checkpoint": state.get("checkpoint"),
        "last_success": state.get("last_success"),
        "last_run": state.get("last_run"),
        "last_status": last.get("status"),
        "last_message": last.get("message"),
        "ran_before_analysis": sync_result is not None,
        "before_analysis_message": (sync_result or {}).get("message"),
        "auto_hours": 0 if OFFLINE_MODE else VEX_AUTO_SYNC_HOURS,
        "archive_auto_update": vex_manager.auto_archive,
    }


def read_vex_archive_name():
    return vex_manager.archive_name()


def build_classification_summary(rows):
    """Counts per category / group, both as Grype matches and unique CVEs."""
    categories = {key: {"matches": 0, "cves": set()} for key in CATEGORY_ORDER}
    groups = {key: {"matches": 0, "cves": set()} for key in ("A", "B", "C")}
    for row in rows:
        for bucket in (categories[row["category"]], groups[row["group"]]):
            bucket["matches"] += 1
            bucket["cves"].add(row["cve"])

    def finish(bucket):
        return {"matches": bucket["matches"], "cves": len(bucket["cves"])}

    disagreements = {
        # Grype says an update exists, Red Hat VEX says the fixed build is installed
        "vex_fixed_installed_grype_fixed": sum(1 for r in rows if r["category"] == "vex_fixed_installed" and r["grype_fix_state"] == "fixed"),
        # Red Hat VEX lists a fix that Grype does not know yet
        "actionable_grype_not_fixed": sum(1 for r in rows if r["category"] == "actionable" and r["grype_fix_state"] != "fixed"),
        # Grype knows a fix that the local VEX copy does not list yet (VEX data older than Grype DB)
        "affected_no_fix_grype_fixed": sum(1 for r in rows if r["category"] == "affected_no_fix" and r["grype_fix_state"] == "fixed"),
        "actionable_grype_newer_fix": sum(1 for r in rows if r["category"] == "actionable" and r.get("grype_newer_fix")),
    }
    total = len(rows)
    classified = sum(c["matches"] for c in categories.values())
    return {
        "total": {"matches": total, "cves": len({r["cve"] for r in rows})},
        "categories": {k: finish(v) for k, v in categories.items()},
        "groups": {k: finish(v) for k, v in groups.items()},
        "all_classified": classified == total,
        "disagreements": disagreements,
    }


def build_package_updates(rows):
    """Recommended updates: only matches Red Hat VEX confirms as fixable."""
    updates = {}
    for row in rows:
        if row["category"] != "actionable":
            continue
        key = (row["pkg"], row["fixed"])
        target = row["fixed"] or "VEX 참조"
        if row["fixed"] and row.get("fixed_is_source"):
            target = f"{row['src']} 소스 빌드 {row['fixed']} 기준"
        item = updates.setdefault(key, {
            "pkg_name": row["pkg"],
            "installed_version": row["installed"],
            "target_fixed_version": target,
            "severity_high_critical_count": 0,
            "cve_list": [],
            "_seen": set(),
        })
        if row["cve"] in item["_seen"]:
            continue
        item["_seen"].add(row["cve"])
        item["cve_list"].append({"cve_id": row["cve"], "severity": row["severity"]})
        if (row["severity"] or "").lower() in ("important", "critical", "high"):
            item["severity_high_critical_count"] += 1
    result = []
    for item in updates.values():
        item.pop("_seen")
        item["cve_count"] = len(item["cve_list"])
        result.append(item)
    result.sort(key=lambda x: (x["severity_high_critical_count"], x["cve_count"]), reverse=True)
    return result


def infer_os_from_sbom(sbom_path):
    """Best-effort RHEL major/version/arch from an SPDX SBOM (dist tags, purl arch, source version)."""
    try:
        with open(sbom_path, encoding="utf-8") as f:
            packages = json.load(f).get("packages")
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(packages, list):
        return None
    majors, arches = Counter(), Counter()
    root_version = None
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        refs = pkg.get("externalRefs") if isinstance(pkg.get("externalRefs"), list) else []
        rpm_refs = [str(r.get("referenceLocator") or "") for r in refs
                    if isinstance(r, dict) and r.get("referenceType") == "purl"
                    and str(r.get("referenceLocator") or "").startswith("pkg:rpm/")]
        version_info = str(pkg.get("versionInfo") or "")
        if str(pkg.get("SPDXID") or "").startswith("SPDXRef-DocumentRoot") and re.fullmatch(r"\d+(\.\d+)?", version_info):
            root_version = version_info  # collect_sbom.yml passes --source-version <distribution version>
        if not rpm_refs:
            continue
        dist = re.search(r"[.+]el(\d+)", version_info)  # el9_8 and module+el9.2.0 tags
        if dist:
            majors[dist.group(1)] += 1
        arch = re.search(r"[?&]arch=([^&#]+)", rpm_refs[0])
        if arch and arch.group(1) not in ("noarch", "src"):
            arches[arch.group(1)] += 1
    if not majors:
        return None
    top = majors.most_common()
    root_major = root_version.split(".")[0] if root_version else None
    tied = [m for m, count in top if count == top[0][1]]
    major = root_major if root_major in tied else sorted(tied)[-1]
    version = root_version if root_major == major else major
    result = {"os_major": major, "os_version": version}
    if arches:
        result["architecture"] = arches.most_common(1)[0][0]
    return result


def find_non_redhat_packages(sbom_path):
    """Packages whose SPDX supplier is not Red Hat: outside VEX and Grype RHEL data."""
    try:
        with open(sbom_path, encoding="utf-8") as f:
            packages = json.load(f).get("packages", [])
    except (OSError, ValueError):
        return {"count": None, "packages": []}
    names = []
    for pkg in packages:
        if pkg.get("name") in (None, "", "gpg-pubkey"):
            continue
        # Only installed RPMs count; skip the SBOM root (scanned directory) and other non-package entries
        purls = [ref.get("referenceLocator", "") for ref in pkg.get("externalRefs", [])
                 if ref.get("referenceType") == "purl"]
        if not any(p.startswith("pkg:rpm/") for p in purls):
            continue
        supplier = f"{pkg.get('supplier', '')} {pkg.get('originator', '')}"
        if "red hat" not in supplier.lower():
            names.append(f"{pkg.get('name')}-{pkg.get('versionInfo', '')}")
    return {"count": len(names), "packages": sorted(names)[:200]}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
