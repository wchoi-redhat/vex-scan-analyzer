#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: sudo $0 /path/to/vex-scan-offline" >&2
    exit 2
fi
if [[ $EUID -ne 0 ]]; then
    echo "Run this script as root on the disconnected analysis node" >&2
    exit 1
fi

python_bin=${PYTHON_BIN:-python3}
for command_name in podman tar sha256sum "$python_bin"; do
    command -v "$command_name" >/dev/null || { echo "Missing prerequisite: $command_name (see OFFLINE.md)" >&2; exit 1; }
done

bundle_dir=$(cd "$1" && pwd)
cd "$bundle_dir"
sha256sum --check SHA256SUMS
"$python_bin" - <<'CHECK'
import json, platform, sys
from pathlib import Path
m = json.loads(Path("manifest.json").read_text())
if m.get("python_version") and m["python_version"].split(".")[:2] != platform.python_version().split(".")[:2]:
    sys.exit("Python major/minor mismatch: rebuild the bundle for this interpreter")
if m.get("architecture") and m["architecture"] != platform.machine():
    sys.exit("Architecture mismatch: rebuild the bundle for this host")
CHECK

podman load --input images/grype.oci.tar
podman image exists registry.redhat.io/hi/grype:latest
podman volume create vex-scan-grype-db >/dev/null
volume_dir=$(podman volume inspect vex-scan-grype-db --format '{{.Mountpoint}}')
if [[ -e "$volume_dir/6/vulnerability.db" ]]; then
    echo "Grype DB volume already contains a database; inspect it before importing" >&2
    exit 1
fi
tar -C "$volume_dir" -xzf grype-db.tar.gz
chown -R 65532:65532 "$volume_dir"

install -d -m 0755 /opt/vex-scan-app /var/lib/vex-scan-app/data/vex_db /var/lib/vex-scan-app/data/sbom
tar -C /opt/vex-scan-app -xzf app.tar.gz
# Replace the VEX index atomically while the service is stopped
systemctl stop vex-scan-app.service 2>/dev/null || true
install -d -m 0755 /var/lib/vex-scan-app/data/vex_db/index
install -m 0644 vex-index.db /var/lib/vex-scan-app/data/vex_db/index/.vex-index.db.import
mv -f /var/lib/vex-scan-app/data/vex_db/index/.vex-index.db.import /var/lib/vex-scan-app/data/vex_db/index/vex-index.db
install -m 0644 manifest.json /var/lib/vex-scan-app/data/offline-bundle.json
"$python_bin" -m venv /opt/vex-scan-app/.venv
/opt/vex-scan-app/.venv/bin/pip install --only-binary=:all: --no-index --find-links "$bundle_dir/wheels" -r /opt/vex-scan-app/requirements.txt

install -m 0644 /opt/vex-scan-app/systemd/vex-scan-app.service /etc/systemd/system/vex-scan-app.service
install -d -m 0755 /etc/systemd/system/vex-scan-app.service.d
printf 'VEX_OFFLINE_MODE=1\n' > /etc/vex-scan-offline.env
chmod 0644 /etc/vex-scan-offline.env
cat > /etc/systemd/system/vex-scan-app.service.d/offline.conf <<'EOF'
[Service]
Environment=VEX_OFFLINE_MODE=1
EnvironmentFile=/etc/vex-scan-offline.env
ExecStart=
ExecStart=/opt/vex-scan-app/.venv/bin/python /opt/vex-scan-app/app.py
EOF
systemctl daemon-reload
systemctl enable vex-scan-app.service
systemctl restart vex-scan-app.service
echo "Disconnected analysis node is ready. Import the Syft image on every target node."
