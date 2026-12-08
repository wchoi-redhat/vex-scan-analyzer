# 인터넷 없는 환경의 설치·운영

분석 서버가 인터넷에 접속하지 않아도 설치할 수 있습니다. **연결된 준비 서버에서 설치 자재를 만들고 이동식 매체 또는 승인된 반입 경로로 옮깁니다.** GitHub 접근도 폐쇄망 서버에는 필요하지 않습니다.

## 1. 준비할 자재

| 자재 | 준비 위치 / 설치 위치 |
| --- | --- |
| 앱 소스·HTML·설치 스크립트 | 이 저장소 → 번들 `app.tar.gz` 및 루트 설치 스크립트 |
| Python 의존성 wheel | 준비 서버에서 다운로드 → `wheels/`; 폐쇄망 pip는 `--no-index` 사용 |
| Grype 이미지 | 반드시 `registry.redhat.io/hi/grype:latest` → 분석 서버 root 저장소 |
| Syft 이미지 | 반드시 `registry.redhat.io/hi/syft:latest` → 대상 SSH 사용자 저장소 |
| Grype DB | 준비 서버의 `vex-scan-grype-db` 볼륨 → 분석 서버 같은 이름 볼륨 |
| VEX 인덱스 | 전체/증분 동기화 완료한 SQLite 인덱스 → 분석 서버 |
| OS RPM 및 의존성 | 승인된 내부 RHEL 저장소, RHEL 설치 미디어 또는 사전 다운로드한 RPM 묶음 |
| SSH 키/대상 공개키 등록 | 운영 환경에서 별도로 준비; 번들과 Git에 개인키를 넣지 않음 |

준비 서버와 설치 서버는 **RHEL 릴리스·CPU 아키텍처·Python 메이저/마이너 버전**을 맞춥니다. 현재 고정 의존성은 Python 3.9~3.12 환경을 권장하며, 최신 Python에 대응 wheel이 없으면 번들 생성을 중단합니다. 소스 패키지를 가져가 폐쇄망에서 빌드하는 방식은 사용하지 않습니다.

OS 필수 항목: 분석 서버는 Podman, Ansible Core, Python/venv/pip, OpenSSH 클라이언트, tar, coreutils. 대상 서버는 Podman, SSH 서버, Ansible 호환 Python입니다. RHEL 8에서는 사용할 Python 버전과 Ansible 호환성을 먼저 확인합니다.

### 내부 RPM 저장소가 없을 때

설치 대상과 같은 RHEL 릴리스/아키텍처 및 저장소 구성을 가진 준비 호스트에서 실행합니다. 다음은 해당 패키지가 활성 RHEL 저장소에 존재하는 환경의 예시입니다.

```bash
sudo dnf install -y dnf-plugins-core
mkdir -p /mnt/transfer/os-rpms
sudo dnf download --resolve --alldeps --destdir /mnt/transfer/os-rpms \
  podman ansible-core python3 python3-pip openssh-clients openssh-server tar coreutils
```

대상별 RHEL 버전이 다르면 RPM 묶음도 따로 만듭니다. RHEL 8의 별도 Python 패키지 등은 선택한 설치 구성에 맞춰 추가합니다. `--alldeps`로 준비 호스트에 이미 설치된 의존성도 수집하고, 목적지와 같은 신규 VM에서 외부 저장소를 끈 설치를 검증합니다. RHEL RPM은 구독/배포 정책에 따라 내부 반입하며 GitHub에 올리지 않습니다.

## 2. 연결된 준비 서버에서 번들 생성

저장소 소스와 Python 가상환경을 [MANUAL.md](MANUAL.md)에 따라 준비합니다. 먼저 root 이미지 저장소에 두 이미지를 받습니다.

```bash
sudo podman login registry.redhat.io
sudo podman pull registry.redhat.io/hi/grype:latest
sudo podman pull registry.redhat.io/hi/syft:latest
sudo podman run --rm -v vex-scan-grype-db:/cache:U -e GRYPE_DB_CACHE_DIR=/cache \
  registry.redhat.io/hi/grype:latest db update
sudo env VEX_DATA_DIR=/var/lib/vex-scan-app/data/vex_db \
  .venv/bin/python vex_manager.py sync
sudo env VEX_DATA_DIR=/var/lib/vex-scan-app/data/vex_db \
  .venv/bin/python vex_manager.py status
sudo env PYTHON_BIN="$PWD/.venv/bin/python" OS_RPM_DIR=/mnt/transfer/os-rpms \
  ./scripts/offline-export.sh /mnt/transfer/vex-scan-offline
```

내부 RHEL 저장소/미디어를 사용할 경우 `OS_RPM_DIR`는 생략합니다. 출력 디렉토리는 비어 있어야 합니다. 이미지/Grype DB를 변경하거나 분석하는 동안에는 내보내지 않습니다. SQLite는 backup API로 일관된 복사본을 만듭니다.

`status`에서 동기화 결과와 재시도 대기 상태를 확인합니다. 전체 스냅숏과 증분이 완료된 인덱스를 반입해야 판정 누락을 줄일 수 있습니다. 불완전 인덱스는 `cached_subset`으로 기록하며 없는 CVE는 미확인으로 남습니다.

번들에는 `app.tar.gz`, `images/`, `grype-db.tar.gz`, `vex-index.db`, `wheels/`, 선택한 `rpms/`, `manifest.json`, `SHA256SUMS`, 두 가져오기 스크립트와 이 문서가 포함됩니다. DB와 이미지 크기는 변동하므로 번들 원본과 설치 후 데이터가 함께 들어갈 공간을 준비합니다. 현재 Grype DB 내보내기는 스키마 6 경로를 검사합니다. 이미지가 다른 스키마를 사용하면 스크립트 검증 및 호환 작업이 필요합니다.

## 3. 인터넷 없는 분석 서버에 설치

반입한 번들의 체크섬을 확인하고 OS 패키지를 내부 저장소 또는 반입 RPM으로 먼저 설치합니다. 다음 RPM 명령은 **모든 외부 저장소를 비활성화**합니다.

```bash
cd /mnt/transfer/vex-scan-offline
sha256sum --check SHA256SUMS
sudo dnf --disablerepo='*' install ./rpms/*.rpm
sudo ./offline-import-analysis.sh "$PWD"
sudo systemctl status vex-scan-app.service
```

내부 저장소를 쓰는 경우 RPM 설치 줄을 해당 내부 저장소 설치 절차로 대체합니다. 별도 Python을 쓰면 `sudo env PYTHON_BIN=/usr/bin/python3.11 ./offline-import-analysis.sh "$PWD"`처럼 지정합니다. 번들을 만든 Python 메이저/마이너와 맞아야 합니다.

설치 스크립트는 이미지를 `podman load`로 복원하고, Python 패키지를 로컬 wheel에서만 설치합니다. 서비스를 오프라인 모드로 구성합니다. 이어서 SSH 설정 파일을 준비합니다.

```bash
sudo install -m 0600 /opt/vex-scan-app/.env.example /etc/vex-scan-app.env
sudo vi /etc/vex-scan-app.env
# VEX_OFFLINE_MODE=1 및 실제 TARGET_SSH_USER, TARGET_SSH_PRIVATE_KEY 설정
sudo systemctl restart vex-scan-app.service
```

설치기는 마지막에 읽는 `/etc/vex-scan-offline.env`에도 `VEX_OFFLINE_MODE=1`을 기록해 일반 설정 파일의 기본값으로 온라인 모드가 켜지는 것을 방지합니다. **두 설정 파일 모두 오프라인 값을 유지**합니다. 앱은 설치 후 `http://<분석서버>:5000`에서 사용합니다.

## 4. 각 대상 노드에 Syft 설치

대상의 OS 필수 패키지를 내부 저장소/해당 OS용 RPM으로 먼저 준비합니다. 번들에서 아래 세 파일을 옮깁니다.

- `images/syft.oci.tar`
- `images/syft.oci.tar.sha256`
- `offline-import-target.sh`

대상 노드에서 **분석 서버가 접속하는 SSH 사용자**로 실행합니다. root와 일반 사용자의 Podman 이미지 저장소는 분리됩니다.

```bash
./offline-import-target.sh ./syft.oci.tar
podman image exists registry.redhat.io/hi/syft:latest
```

## 5. 설치 확인과 운영

```bash
curl -I http://127.0.0.1:5000/static/vendor/bootstrap/bootstrap.min.css
sudo podman image exists registry.redhat.io/hi/grype:latest
sudo podman volume inspect vex-scan-grype-db
sudo journalctl -u vex-scan-app.service -n 50
```

화면에서 **오프라인 · 로컬 데이터 기준** 표시와 비활성화된 VEX 동기화 버튼을 확인합니다. 대상 SSH 연결을 확인한 뒤 한 호스트를 스캔하고, 결과의 대상 OS/데이터 기준 시각 및 HTML 다운로드·인쇄를 확인합니다.

오프라인 모드에서는 컨테이너 `--network=none`, 이미지 `--pull=never`로 실행하고, Grype DB 자동 갱신 및 VEX 외부 요청을 중지합니다. 대상 SSH 통신은 필요합니다. Bootstrap도 앱 내부 파일을 사용합니다. Grype DB의 오래됨 검사를 끄므로 운영자가 번들 기준 시각을 확인하고 정기적으로 갱신해야 합니다.

## 6. 갱신과 복구

기존 Grype DB가 있으면 가져오기 스크립트는 덮어쓰지 않고 중단합니다. 유지보수 시간에 서비스를 중지하고 앱·설정·VEX 데이터·Grype 볼륨을 백업한 뒤, 기존 볼륨을 별도로 보존하고 새 빈 볼륨을 준비하여 새 번들을 설치합니다. SSH 설정과 오프라인 모드를 유지하고 재스캔으로 검증합니다. 실패 시 백업한 코드/설정/데이터로 복구합니다.

VEX만 갱신할 경우 연결된 환경에서 받은 `csaf_vex_YYYY-MM-DD.tar.zst`와 `.sha256`을 함께 옮길 수 있습니다.

```bash
sudo env VEX_OFFLINE_MODE=1 VEX_DATA_DIR=/var/lib/vex-scan-app/data/vex_db \
  /opt/vex-scan-app/.venv/bin/python /opt/vex-scan-app/vex_manager.py import /mnt/transfer/csaf_vex_YYYY-MM-DD.tar.zst
```

원본 아카이브만 가져오면 이후 증분은 포함되지 않아 인덱스는 미완성 상태이며 없는 CVE는 미확인입니다. 완전한 기준 데이터를 원하면 연결된 환경에서 전체/증분 완료한 새 번들을 반입합니다. 패치 효과는 예상치이며 실제 완료는 업데이트 후 재스캔으로 확인합니다.
