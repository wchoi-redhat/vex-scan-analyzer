# RHEL VEX & SBOM 취약점 분석 시스템 사용자 및 운영 매뉴얼 (호스트 직접 설치 & Systemd)

본 시스템은 **Red Hat Hardened Images (RHHI: `syft`, `grype`)** 컨테이너를 활용하되, 웹 애플리케이션 자체는 **분석 노드 호스트에 직접 설치하여 systemd 서비스로 운영하는** RHEL VEX & SBOM 취약점 분석 시스템입니다.

인터넷이 차단된 환경의 번들 생성·설치 절차는 [OFFLINE.md](OFFLINE.md)를 참고하세요.

타깃 시스템의 OS 버전을 자동 감지하고, Grype 탐지 결과를 **Red Hat CSAF VEX 판정과 교차 확인**하여 실제 조치 대상(Red Hat 수정 빌드가 있는 패키지)과 Red Hat VEX에 근거가 없는 **Grype 단독** 결과를 구분해 보고합니다.

---

## 목차
1. [시스템 아키텍처](#1-시스템-아키텍처)
2. [사전 준비 사항](#2-사전-준비-사항)
3. [설치 가이드 (호스트 직접 설치)](#3-설치-가이드-호스트-직접-설치)
4. [Systemd 서비스 등록 및 운영](#4-systemd-서비스-등록-및-운영)
5. [웹 대시보드 사용 가이드](#5-웹-대시보드-사용-가이드)
6. [판정 기준과 분류](#6-판정-기준과-분류)
7. [타깃 OS 버전 판별 및 CSAF VEX 대조 메커니즘](#7-타깃-os-버전-판별-및-csaf-vex-대조-메커니즘)
8. [CSAF VEX 동기화 메커니즘 (Full & Delta Sync)](#8-csaf-vex-동기화-메커니즘-full--delta-sync)
9. [문제 해결 및 트러블슈팅](#9-문제-해결-및-트러블슈팅)

---

## 1. 시스템 아키텍처

```
[분석 노드 호스트 (RHEL 8/9)]
  ├── Python Flask 웹 앱 (systemd 서비스: vex-scan-app, 포트 5000)
  │     ├── ansible-runner (Playbook 실행)
  │     └── CSAF VEX 로컬 DB (/var/lib/vex-scan-app/data/vex_db)
  │
  ├── Ansible SSH ─────────────────────────────────► [타깃 RHEL 노드]
  │                                                    │
  │                                              RHHI Syft 컨테이너 실행
  │                                              (registry.redhat.io/hi/syft:latest, RPM DB 스캔)
  │                                                    │
  │ ◄── SBOM (*-sbom.json) & OS 메타데이터 (*-meta.json) 전송
  │
  └── podman run RHHI Grype 컨테이너 (hi/grype)
        - `--distro rhel:<OS_MAJOR>` 타깃 OS 배포판 제약 적용
        - SBOM 스캔 ➔ CVE 목록
        - CSAF VEX 대조 ➔ 5단계 패치 상태 분류
        - Grype × Red Hat VEX 분류 (교차 확인 / Grype 단독 / 미확인)
        - 웹 UI 리포트 / PDF 보고서 생성
```

### 데이터 디렉토리 구조
```
/var/lib/vex-scan-app/data/
├── sbom/                   # 수집된 타깃 노드별 SBOM 및 OS 메타데이터
│   ├── <hostname>-sbom.json
│   └── <hostname>-meta.json
└── vex_db/                 # Red Hat CSAF VEX 로컬 인덱스 (index/vex-index.db 약 100MB, 이전 세대 .prev)
```

---

## 2. 사전 준비 사항

- 분석 노드: Python 3.9~3.12 환경을 제공하는 RHEL, Podman, Ansible Core, SSH 클라이언트. RHEL 8은 기본 Python 버전을 확인하고 별도 Python 3.9 이상을 준비합니다.
- 대상 노드: RHEL 8/9/10, Ansible이 사용할 Python, Podman, RPM DB 읽기 권한과 SSH 키 인증. SSH 사용자의 rootless Podman 실행 환경이 필요합니다.
- Red Hat 레지스트리 접근 권한. 분석 노드는 서비스 실행 사용자(root)의 이미지 저장소에 Grype를, 대상 노드는 SSH 사용자의 이미지 저장소에 Syft를 설치합니다.
- 이 앱에는 자체 로그인 기능이 없으며 서비스는 root로 실행됩니다. 신뢰할 수 있는 관리망에서 사용하고 외부 제공 시 인증/TLS 프록시를 구성합니다.
- Grype DB, 이미지와 번들은 수 GiB 이상을 차지합니다. 용량은 버전에 따라 달라지므로 반입 전 실제 크기와 여유 공간을 확인합니다.

## 3. 설치 가이드 (호스트 직접 설치)

### 1) 소스와 Python 환경 준비

저장소가 비공개라면 먼저 GitHub 접근 권한과 Git 인증을 준비합니다. 다음은 Python 3.9~3.12가 `python3`인 분석 노드 기준입니다.

```bash
sudo dnf install -y git podman ansible-core python3-pip rsync openssh-clients
git clone https://github.com/wchoi-redhat/vex-scan-analyzer.git
cd vex-scan-analyzer
sudo install -d /opt/vex-scan-app
sudo rsync -a --exclude=.git --exclude=.venv --exclude=__pycache__ ./ /opt/vex-scan-app/
sudo python3 -m venv /opt/vex-scan-app/.venv
sudo /opt/vex-scan-app/.venv/bin/pip install -r /opt/vex-scan-app/requirements.txt
sudo install -d /var/lib/vex-scan-app/data/sbom /var/lib/vex-scan-app/data/vex_db
```

### 2) SSH 설정

기본 대상 사용자는 `redhat`, 키 경로는 `/home/redhat/.ssh/id_ed25519`입니다. 환경에 맞게 설정 예시를 복사하고 편집합니다. 키 자체는 저장소에 포함하지 않습니다.

```bash
sudo install -m 0600 .env.example /etc/vex-scan-app.env
sudo vi /etc/vex-scan-app.env
# TARGET_SSH_USER와 TARGET_SSH_PRIVATE_KEY를 실제 계정/키 경로로 설정
sudo ssh -i /home/redhat/.ssh/id_ed25519 redhat@rhel.example.com true
```

최초 접속 시 대상 호스트 키를 확인하고, 해당 공개키를 대상 사용자의 `authorized_keys`에 등록합니다. 마지막 명령의 사용자·키·호스트명도 실제 환경에 맞게 바꿉니다. 서비스(root)가 키를 읽을 수 있어야 합니다.

### 3) 승인된 이미지 준비

분석 노드에서 root의 이미지 저장소에 Grype를 준비합니다.

```bash
sudo podman login registry.redhat.io
sudo podman pull registry.redhat.io/hi/grype:latest
```

각 대상 노드에서는 **SSH 사용자로 로그인하여** Syft를 준비합니다.

```bash
podman login registry.redhat.io
podman pull registry.redhat.io/hi/syft:latest
```

Syft/Grype는 다른 레지스트리에서 가져오지 않습니다. 오프라인 번들을 내보내는 노드에는 root 이미지 저장소에 두 이미지가 모두 필요합니다.

## 4. Systemd 서비스 등록 및 운영

```bash
sudo cp /opt/vex-scan-app/systemd/vex-scan-app.service /etc/systemd/system/
sudo mkdir -p /etc/systemd/system/vex-scan-app.service.d
sudo tee /etc/systemd/system/vex-scan-app.service.d/python.conf >/dev/null <<'UNIT'
[Service]
ExecStart=
ExecStart=/opt/vex-scan-app/.venv/bin/python /opt/vex-scan-app/app.py
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now vex-scan-app.service
sudo systemctl status vex-scan-app.service
```

브라우저에서 `http://<분석노드>:5000`으로 접속합니다. 방화벽은 필요한 관리망에서만 접근하도록 설정합니다. 서비스는 `/etc/vex-scan-app.env`를 읽으며 환경변수 변경 후 재시작해야 합니다. `python app.py` 직접 실행 시에는 이 파일을 자동으로 읽지 않습니다.

```bash
sudo systemctl restart vex-scan-app.service
sudo journalctl -u vex-scan-app.service -f
```

### 환경변수

| 이름 | 기본값 | 의미 |
| --- | --- | --- |
| `TARGET_SSH_USER` | `redhat` | 대상 SSH 계정 |
| `TARGET_SSH_PRIVATE_KEY` | `/home/redhat/.ssh/id_ed25519` | 분석 노드의 개인키 경로 |
| `SBOM_DIR` | `/var/lib/vex-scan-app/data/sbom` | SBOM/OS 메타데이터 저장 |
| `VEX_DATA_DIR` | `/var/lib/vex-scan-app/data/vex_db` | SQLite VEX 인덱스 저장 |
| `GRYPE_IMAGE` | `registry.redhat.io/hi/grype:latest` | 승인된 Grype 이미지; 다른 레지스트리 사용 금지 |
| `RHEL_STREAM` | `mainline` | `mainline`, `eus`, `e4s`, `aus`; 대상 구독 스트림에 맞춤 |
| `VEX_OFFLINE_MODE` | `0` | `1`이면 외부 조회·DB 자동 갱신·이미지 pull 중지 |
| `VEX_AUTO_SYNC_HOURS` | `6` | 전체 인덱스 구축 후 백그라운드 동기화 주기; 0이면 끔 |
| `VEX_SYNC_MAX_AGE_MIN` | `60` | 분석 전 동기화 판단 기준; 0이면 끔 |
| `VEX_PRE_ANALYSIS_SYNC_WAIT` | `120` | 분석 전 동기화 최대 대기 초 |
| `VEX_ARCHIVE_AUTO_UPDATE` | `1` | 새 전체 스냅숏 확인/재구축 여부 |
| `VEX_AUTO_SYNC_THREAD` | `1` | 0이면 백그라운드 스레드 중지; 테스트용 |
| `VEX_OFFLINE_MANIFEST` | `/var/lib/vex-scan-app/data/offline-bundle.json` | 반입 번들 정보 |

`RHEL_STREAM`은 서버 단위 설정입니다. 서로 다른 구독 스트림은 설정을 맞춘 별도 실행 환경으로 분석합니다. 자동 동기화 주기를 모두 0으로 해도 온라인의 개별 VEX 조회나 Grype DB 갱신은 가능하므로 완전 폐쇄망에는 반드시 오프라인 모드를 설정합니다.

---

## 5. 웹 대시보드 사용 가이드

1. **접속**: `http://<분석노드-IP>:5000`
2. **VEX DB 동기화**:
   - 우측 상단 **`VEX DB 동기화`** 버튼 클릭.
   - 최초 실행 시 전체 아카이브를 `/var/lib/vex-scan-app/data/vex_db`에 구축하고, 이후에는 마지막 동기화 이후 변경분만 증분 동기화합니다 (8장).
   - 한 번이라도 전체 동기화가 된 상태에서 온라인이면 **자동으로 증분 동기화**합니다 (기본 6시간마다, 분석 시작 시 마지막 성공이 60분보다 오래됐으면 먼저 실행).
3. **타깃 스캔 실행**:
   - **타깃 RHEL 호스트**: 타깃 IP 또는 FQDN 입력 (SBOM은 `<입력값>-sbom.json`으로 저장됨)
   - **Ansible로 Syft SBOM 및 OS 팩트 수집**: 체크 유지
   - **Red Hat VEX 교차 확인 항목만 상세 목록에 표시 (권장)**: 기본 체크됨. 분류별 건수는 항상 전체를 표시합니다.
   - **`취약점 분석 시작`** 클릭
4. **결과 확인**:
   - **타깃 정보 배너**: OS 버전, 커널, VEX 판정 기준 스트림, VEX 데이터 기준 시각
   - **Grype 탐지 결과 × Red Hat VEX 분류표**: 아래 6장의 A/B/C 분류를 매치 수·고유 CVE 수로 표시
   - **조치 대상 패키지 탭**: Red Hat 수정 빌드가 있는 패키지와 해결되는 CVE 목록
   - **매치별 상세 탭**: 분류 필터·검색 지원 (최대 1,000행 표시)
   - **범위 밖 패키지 탭**: 공급사가 Red Hat이 아닌 패키지 (별도 점검 대상)

---

## 6. 판정 기준과 분류

Red Hat은 자사가 배포하는 패키지의 CVE를 직접 분석하고 수정 사항을 백포트하며, 그 판정을 제품 스트림별 **CSAF VEX**로 공개합니다. 따라서 Red Hat 패키지의 취약 여부는 **Red Hat VEX를 최종 기준**으로 삼고, VEX에 근거가 없는 Grype 단독 탐지 결과는 조치 대상에서 제외하고 참고로만 표시합니다.

분류 단위는 **매치 = CVE × 설치 패키지**입니다. 같은 CVE가 여러 패키지에 걸리면 매치는 여러 건, 고유 CVE는 1개로 셉니다.

| 그룹 | 분류 | 의미 / 조치 |
| :--- | :--- | :--- |
| **A. Red Hat VEX 교차 확인** | 조치 대상 | 설치 버전 < Red Hat 수정 빌드 → 업데이트 |
| | 패치 미제공 (Red Hat 판정) | `known_affected` (Will not fix, Fix deferred, Out of support scope 등) → 위험 수용·완화 |
| | Red Hat 분석 중 | `under_investigation` → 모니터링 |
| | 수정 빌드 이미 설치 | 설치 버전 ≥ 수정 빌드 |
| | 영향 없음 (오탐) | `known_not_affected` → 제외 |
| **B. Grype 단독** | VEX 문서 없음 | Red Hat이 해당 CVE의 VEX를 발행하지 않음 (철회·미취급) |
| | 이 패키지 항목 없음 | VEX 문서에 대상 스트림의 해당 패키지 판정이 없음 |
| **C. VEX 미확인** | VEX 문서 확인 불가 | 오프라인 캐시에 없거나 조회 실패 — Grype 단독으로 단정하지 않음 |

- **판정 기준 스트림**: 기본은 메인 스트림(`RHEL_STREAM=mainline`)으로, 가장 최신 마이너의 수정 빌드를 기준으로 합니다(메인 스트림 호스트는 `dnf update`로 최신 마이너 빌드를 받기 때문). EUS/E4S/AUS 구독 호스트는 `RHEL_STREAM=eus|e4s|aus`로 설정하면 호스트의 마이너 버전과 정확히 일치하는 스트림으로 판정합니다.
- **패키지 매칭**: 바이너리 패키지명으로 먼저 찾고, 없으면 소스 RPM 이름(purl `upstream`)으로 찾습니다. 버전 비교는 RPM EVR 규칙을 따릅니다(시스템 RPM 바인딩이 없으면 Python 구현 사용).
- **데이터 기준 시각**: 결과에 Grype DB 빌드 시각(`grype db status`)과 Red Hat VEX 기준 시각(증분 동기화 체크포인트, 없으면 아카이브 날짜)을 함께 표시합니다. **VEX 기준 시각이 Grype DB 빌드 시각보다 실제로 이전일 때만** "VEX가 오래됨" 경고를 띄우고, 그렇지 않은 판단 차이는 정보로만 표시합니다(대부분 하위 패키지 버전 표기 차이 등). 증분 동기화에 실패해 재시도 대기 중인 문서가 있으면 그 수를 함께 안내합니다.
- **수정 빌드 선택**: 메인 스트림 후보 중 EVR이 가장 높은 빌드를 권장 버전으로 표시합니다. 설치 빌드가 권장 버전 이상이거나, 같은 배포 태그(`el9`, `el9_8` 등)의 수정 빌드 이상이면 "수정 빌드 이미 설치"로 봅니다. 자체 항목이 없는 하위 패키지(예: perl-AutoLoader)는 소스 RPM 빌드 기준으로 비교하며, purl에 소스 에포크가 없어 수정 빌드의 에포크를 빌려 씁니다.
- **분석 범위 밖**: EPEL·서드파티 RPM은 Red Hat VEX와 Grype RHEL 데이터 어디에도 없으므로 별도로 점검해야 합니다.

### PDF 보고서 생성
1. 스캔 완료 후 결과 패널 우측 상단의 **`보고서 준비`** 버튼 클릭 후 **`인쇄용 열기`**
2. 요약, 판정 기준, 대상 시스템, A/B/C 분류표, 권장 패키지 업데이트, 범위 밖 패키지가 포함됩니다.
3. 브라우저 인쇄 기능(Ctrl+P)에서 **"PDF로 저장"** 선택

---

## 7. 타깃 OS 버전 판별 및 CSAF VEX 대조 메커니즘

0. **RPM DB 수집**: RHEL 9/10은 SQLite(`rpmdb.sqlite`), RHEL 8은 BerkeleyDB(`Packages`) 형식이며 Syft가 둘 다 읽습니다. playbook은 `/var/lib/rpm`(RHEL 10은 `/usr/lib/sysimage/rpm` 심볼릭 링크)에서 DB 파일만 복사해 스캔하고, RPM 수 확인 작업에 별도 `python3` 명령을 요구하지 않습니다. Ansible 실행에 필요한 Python 인터프리터는 대상에 있어야 합니다.
1. **Ansible Fact Gathering**: OS 버전·아키텍처·커널을 수집해 `<입력 호스트>-meta.json`으로 저장 (SBOM과 같은 이름 규칙, 다른 호스트의 메타데이터를 추정해 쓰지 않음)
2. **Grype**: `grype --distro rhel:<OS_MAJOR>`로 취약 후보(CVE × 패키지)를 찾음
3. **VEX 제품 스트림 선택**: CSAF `product_tree`의 CPE로 대상 스트림의 제품 ID를 고름 (메인 스트림: `cpe:/o:redhat:enterprise_linux:9[::*]`, EUS: `cpe:/a:redhat:rhel_eus:9.N::*`)
4. **판정**: `product_status`(`fixed` / `known_affected` / `under_investigation` / `known_not_affected`)와 `relationships`, `remediations`를 해석해 6장의 분류로 매핑

---

## 8. CSAF VEX 동기화 메커니즘 (Full & Delta Sync)

- **1회차 (Full Archive)**: `archive_latest.txt` ➔ `csaf_vex_YYYY-MM-DD.tar.zst`(약 400MB)를 **스트림으로 읽어** RHEL 8/9/10 판정에 필요한 항목만 SQLite 인덱스(`vex_db/index/vex-index.db`, 약 100MB)에 넣습니다. 압축 파일도, 풀린 문서(약 24GB)도 디스크에 남지 않습니다.
  - 다운로드 바이트로 sha256을 계산해 `<archive>.sha256`과 대조하고, 스냅숏 이후 증분까지 반영한 뒤에만 기존 인덱스와 원자적으로 교체합니다(이전 세대는 `vex-index.db.prev`로 보관).
  - **주간 스냅숏 자동 갱신**: Red Hat은 전체 스냅숏을 주 1회 새로 냅니다. 자동 동기화(기본 6시간마다)는 매번 `archive_latest.txt`를 확인해 새 스냅숏이면 스트림으로 인덱스를 다시 만들고, 그 스냅숏 이후 증분을 반영합니다(실제 사례: 2026-11-23 `csaf_vex_2026-11-22.tar.zst`로 자동 재구축).
  - `VEX_ARCHIVE_AUTO_UPDATE=0`이면 스냅숏 확인·재구축을 하지 않고 증분만 반영합니다(대역폭이 제한된 환경 등). 폐쇄망 모드(`VEX_OFFLINE_MODE=1`)에서는 이 값과 관계없이 스냅숏 확인·증분·개별 조회 모두 네트워크에 접속하지 않으며, 스냅숏은 `vex_manager.py import`로 수동 갱신합니다.
- **2회차 이후 (Delta Sync)**: `changes.csv`/`deletions.csv`에서 **체크포인트 이후 변경분만** 받습니다.
  - 체크포인트·재시도 목록은 인덱스 안에 저장됩니다. 첫 증분은 아카이브 멤버에 기록된 스냅숏 시각 − 1시간부터 시작하고(시각이 비정상이면 아카이브 날짜 − 2일), 이후에는 24시간 겹침 구간을 둡니다.
  - 증분이 한 번도 성공하지 않은 인덱스는 "미완성"으로 표시되며, 이때 문서가 없는 CVE는 "VEX 문서 없음"이 아니라 "VEX 미확인"으로 분류합니다. 재시도 대기 중인 문서의 CVE도 "VEX 미확인(갱신 대기)"입니다.
  - 매 실행마다 24시간 겹침 구간을 다시 확인해 늦게 반영된 행을 놓치지 않습니다. 이미 같은 변경 시각의 버전을 반영한 문서는 다시 받지 않습니다(인덱스의 `applied` 기록).
  - 삭제는 Red Hat 서버에서 실제로 404인 것을 확인한 뒤에만 수행하고, 다시 발행된 문서는 새로 받습니다.
  - 일부 문서 다운로드에 실패하면 결과를 `partial`로 보고하고, 실패한 시점부터 다음 동기화 때 다시 받습니다. `changes.csv`가 동기화 구간 전체를 포함하지 않으면(잘린 응답 등) 실패로 처리합니다.
- **자동 증분 동기화** (온라인 모드 + 전체 아카이브가 있을 때):
  - `VEX_AUTO_SYNC_HOURS` (기본 6, 0이면 끔): 백그라운드 주기
  - `VEX_SYNC_MAX_AGE_MIN` (기본 60, 0이면 끔): 분석 시작 시 마지막 성공 동기화가 이보다 오래되면 먼저 동기화
  - `VEX_PRE_ANALYSIS_SYNC_WAIT` (기본 120초): 분석 전 동기화를 기다리는 최대 시간. 넘으면 현재 데이터로 분석하고 동기화는 백그라운드에서 계속
  - 네트워크가 안 되면 기록만 남기고 기존 데이터로 분석합니다. 오프라인 모드(`VEX_OFFLINE_MODE=1`)에서는 네트워크에 접속하지 않습니다.
- **저장 공간 부족 시(여유 1GiB 미만)**: 전체 구축은 실행하지 않고, 분석 중 필요한 CVE 문서만 온라인에서 받아 같은 인덱스에 저장합니다(404면 "VEX 문서 없음", 조회 실패면 "VEX 미확인").
- **명령줄**: `VEX_DATA_DIR=/var/lib/vex-scan-app/data/vex_db python3 vex_manager.py sync|status|import <csaf_vex_YYYY-MM-DD.tar.zst>` (import는 폐쇄망용, `.sha256`이 옆에 있으면 검증).

---

## 9. 문제 해결 및 트러블슈팅

| 증상 | 확인과 조치 |
| --- | --- |
| Ansible SBOM 수집 실패 | 서비스가 사용하는 키/계정으로 SSH 접속 확인. 대상의 Python·Podman·RPM DB 읽기 권한 확인. 같은 사용자가 Syft 이미지를 보유하는지 확인 |
| 이미지 pull 실패 | 해당 실행 사용자로 `podman login registry.redhat.io`; root와 rootless 저장소는 별개 |
| `Grype analysis timed out` | 현재 제한은 300초. 이미지를 미리 받고 Grype DB를 준비. 대형 SBOM의 처리 시간과 메모리/디스크 확인 |
| `Failed to fetch` / 서버 통신 오류 | `systemctl status` 및 `journalctl -u vex-scan-app.service`로 종료/OOM 확인. 브라우저 개발자 도구의 실패 URL·HTTP 상태, 프록시 요청 제한 시간 확인 |
| OS 정보가 없거나 부정확함 | 같은 이름의 `-meta.json` 확인. 없으면 SBOM에서 추정하고 실패 시 RHEL 9 기본값 사용. 정확한 판정을 위해 Ansible 수집을 다시 실행 |
| `No module named zstandard` 등 | 서비스 ExecStart가 가상환경 Python인지 확인하고 해당 가상환경에 `requirements.txt` 설치 |
| VEX 동기화 후에도 온라인 접속 | VEX 자동 갱신/불완전 캐시 개별 조회와 Grype DB 갱신은 별개. 완전 로컬 분석은 OFFLINE.md 절차로 데이터 준비 후 `VEX_OFFLINE_MODE=1` 설정 |
| 보고서 다운로드/인쇄 실패 | 분석 완료 → 보고서 준비 → 인쇄용 열기 또는 HTML 다운로드 순서. `/api/report/html` 응답 확인. 다운로드는 HTML이며 PDF는 브라우저 인쇄로 저장 |
| VEX 미확인 항목 존재 | 인덱스의 완전성·기준 시각·재시도 대기 확인. 오프라인은 최신 완전 번들 반입. 미확인을 영향 없음으로 해석하지 않음 |

### 보고서 해석과 조치 완료 확인

한 CVE가 3개 패키지에서 발견되면 **매치 3건 / 고유 CVE 1개**입니다. 같은 CVE가 서로 다른 분류에 속할 수 있으므로 분류별 고유 CVE 수를 더해 전체 고유 CVE 수로 해석하면 안 됩니다.

업데이트 권고는 Red Hat VEX의 수정 빌드를 기준으로 합니다. 대상의 활성 저장소·구독 스트림에서 그 빌드를 제공하는지 확인하고 변경 절차에 따라 업데이트합니다. 패치 미제공은 완화/위험 수용, 분석 중은 추적, 미확인은 데이터 보완이 필요합니다. Grype 단독과 서드파티 패키지도 별도 검토합니다. 업데이트와 필요한 재부팅 후 SBOM을 새로 수집하여 재스캔하고 보고서를 보관합니다.

### 백업과 업데이트

분석과 동기화가 없는 유지보수 시간에 서비스를 중지하고 `/opt/vex-scan-app`, `/etc/vex-scan-app.env`, systemd drop-in, `/var/lib/vex-scan-app/data` 및 Grype 볼륨을 백업합니다. SQLite는 실행 중 단순 복사 대신 backup API를 쓰거나 서비스를 멈춘 상태에서 복사합니다.

새 코드는 Git에서 받은 뒤 의존성을 가상환경에 설치하고 서비스 재시작, 화면/분석/보고서를 점검합니다. 문제 발생 시 백업한 코드·설정·호환 데이터로 되돌립니다. 기존 `.venv`, 키, 데이터와 사이트별 설정을 소스 배포로 덮어쓰지 않습니다. 폐쇄망 업데이트는 [OFFLINE.md](OFFLINE.md)를 따릅니다.
