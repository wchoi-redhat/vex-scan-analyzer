#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: sudo $0 /path/to/transfer/vex-scan-offline" >&2
    exit 2
fi

bundle_dir=$(realpath -m "$1")
app_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
vex_dir=${VEX_DATA_DIR:-/var/lib/vex-scan-app/data/vex_db}
python_bin=${PYTHON_BIN:-python3}
grype_image=registry.redhat.io/hi/grype:latest
syft_image=registry.redhat.io/hi/syft:latest

for command_name in podman tar sha256sum "$python_bin"; do
    command -v "$command_name" >/dev/null || { echo "Missing command: $command_name" >&2; exit 1; }
done
for image in "$grype_image" "$syft_image"; do
    podman image exists "$image" || { echo "Pull $image from registry.redhat.io first" >&2; exit 1; }
done

volume_dir=${GRYPE_DB_SOURCE:-$(podman volume inspect vex-scan-grype-db --format '{{.Mountpoint}}')}
test -s "$volume_dir/6/vulnerability.db" || { echo "Grype DB is missing from vex-scan-grype-db" >&2; exit 1; }
test -s "$vex_dir/index/vex-index.db" || { echo "VEX index is missing: $vex_dir/index/vex-index.db (run: python3 vex_manager.py sync)" >&2; exit 1; }

if [[ -e "$bundle_dir" ]] && [[ -n $(ls -A "$bundle_dir") ]]; then
    echo "Use an empty bundle directory to avoid mixing old and new artifacts" >&2
    exit 1
fi
mkdir -p "$bundle_dir/images" "$bundle_dir/wheels"
# Optional RPM dependency closure prepared for the destination RHEL release.
if [[ -n ${OS_RPM_DIR:-} ]]; then
    test -d "$OS_RPM_DIR" || { echo "OS_RPM_DIR does not exist" >&2; exit 1; }
    mkdir -p "$bundle_dir/rpms"
    cp "$OS_RPM_DIR"/*.rpm "$bundle_dir/rpms/"
fi
podman save --format oci-archive --output "$bundle_dir/images/grype.oci.tar" "$grype_image"
podman save --format oci-archive --output "$bundle_dir/images/syft.oci.tar" "$syft_image"
(cd "$bundle_dir/images" && sha256sum syft.oci.tar > syft.oci.tar.sha256)
tar -C "$volume_dir" -czf "$bundle_dir/grype-db.tar.gz" .
# Consistent copy of the compact VEX index (~100 MB) via the SQLite backup API
"$python_bin" - "$vex_dir/index/vex-index.db" "$bundle_dir/vex-index.db" <<'PY'
import sqlite3, sys
src = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
assert dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
dst.close(); src.close()
PY
tar -C "$app_dir" -czf "$bundle_dir/app.tar.gz" \
    app.py vex_manager.py vex_index.py vex_classifier.py rpmvercmp.py requirements.txt README.md MANUAL.md OFFLINE.md .env.example THIRD_PARTY_NOTICES.md docs \
    ansible templates static systemd scripts
cp "$app_dir/scripts/offline-import-analysis.sh" "$app_dir/scripts/offline-import-target.sh" "$app_dir/OFFLINE.md" "$bundle_dir/"
"$python_bin" -m pip download --only-binary=:all: --requirement "$app_dir/requirements.txt" --dest "$bundle_dir/wheels"

"$python_bin" - "$bundle_dir" <<'PY'
import datetime
import json
import pathlib
import platform
import sqlite3
import sys

bundle = pathlib.Path(sys.argv[1])
db = sqlite3.connect(f"file:{bundle / 'vex-index.db'}?mode=ro", uri=True)
meta = dict(db.execute("SELECT key, value FROM meta"))
documents = db.execute("SELECT count(*) FROM doc").fetchone()[0]
db.close()
manifest = {
    "python_version": platform.python_version(),
    "architecture": platform.machine(),
    "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "images": ["registry.redhat.io/hi/grype:latest", "registry.redhat.io/hi/syft:latest"],
    "vex_cached_documents": documents,
    "vex_scope": "full_archive" if meta.get("complete") == "1" else "cached_subset",
    "vex_archive": meta.get("archive"),
    "vex_checkpoint": meta.get("checkpoint"),
    "note": "Missing VEX documents remain unverified offline when the bundle contains only a cache subset.",
}
(bundle / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
PY

(
    cd "$bundle_dir"
    find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)
echo "Offline bundle ready: $bundle_dir"
