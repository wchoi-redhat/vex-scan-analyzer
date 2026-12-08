#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 /path/to/syft.oci.tar" >&2
    exit 2
fi

image_archive=$(realpath "$1")
image_dir=$(dirname "$image_archive")
cd "$image_dir"
sha256sum --check "$(basename "$image_archive").sha256"
podman load --input "$image_archive"
podman image exists registry.redhat.io/hi/syft:latest
echo "Syft image is ready for this user on the disconnected target node."
