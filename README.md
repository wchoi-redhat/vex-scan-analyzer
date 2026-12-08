# VEX Scan Analyzer

RHEL 호스트의 RPM 패키지 정보를 SBOM으로 수집하고, Grype 탐지 결과를 **Red Hat CSAF VEX의 제품 스트림별 판정**과 대조하는 웹 기반 분석 도구입니다. 패치할 패키지와 수정 빌드, 패치가 제공되지 않은 항목, 추가 확인이 필요한 항목을 보고서로 제공합니다.

Syft와 Grype 컨테이너 이미지는 **`registry.redhat.io`의 Hardened Images만 사용**합니다. 웹 앱은 분석 노드에 Python으로 설치하며, 온라인·폐쇄망 운영을 지원합니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [설치·사용·운영 매뉴얼](MANUAL.md) | 설치, SSH 설정, 분석 절차, 보고서 해석, 설정, 장애 대응 |
| [폐쇄망 운영 가이드](OFFLINE.md) | 연결된 환경의 번들 생성, 반입, 설치와 갱신 |
| [구조 및 처리 흐름](docs/ARCHITECTURE.md) | 입력 데이터, 처리 단계, 저장소, API |
| [설정 예시](.env.example) | systemd 환경변수 설정 |
| [웹 발표자료](static/vex-scan-app-presentation.html) | 브라우저에서 열 수 있는 기존 소개 자료; 최신 판정 기준은 매뉴얼 참고 |
| [외부 구성요소 안내](THIRD_PARTY_NOTICES.md) | 포함된 UI 자산과 테스트 데이터 출처 |

## 무엇을 보여주나요?

- **A · Red Hat VEX 교차 확인**: 업데이트 가능, 패치 미제공, 분석 중, 수정 빌드 이미 설치, 영향 없음
- **B · Grype 단독**: VEX 문서 또는 해당 스트림의 패키지 판정이 없음
- **C · VEX 미확인**: 데이터 부족이나 조회 실패로 확인하지 못함
- 패키지별 권장 수정 버전과 관련 CVE, 분석 범위 밖 패키지, HTML 다운로드 및 인쇄/PDF 저장

**매치 수**는 CVE × 설치 패키지 조합 수, **고유 CVE 수**는 중복을 제거한 CVE 개수입니다. 패키지 업데이트의 효과는 예상치입니다. 패치 미제공·분석 중·미확인 항목은 별도로 관리하고, 실제 조치 완료는 패치 후 재스캔으로 확인합니다. 이 도구가 패치를 자동으로 설치하지는 않습니다.

## 시작하기

```bash
git clone https://github.com/wchoi-redhat/vex-scan-analyzer.git
cd vex-scan-analyzer
```

[매뉴얼의 설치 순서](MANUAL.md#3-설치-가이드-호스트-직접-설치)에 따라 Python 가상환경과 systemd를 구성합니다. 대상 호스트에는 SSH 접근과 Podman, Syft 이미지가 필요합니다. 기본 접속 주소는 `http://<분석노드>:5000`입니다.

저장소 이름은 `vex-scan-analyzer`이며 기존 설치와 호환되도록 서비스 이름(`vex-scan-app.service`), 설치 경로(`/opt/vex-scan-app`), 데이터 경로는 유지합니다.

## 처리 흐름

```mermaid
flowchart LR
    H[RHEL 대상 호스트] -->|SSH · Syft| S[SBOM + OS 메타데이터]
    S --> G[Grype 취약 후보 탐지]
    R[Red Hat CSAF VEX] -->|전체 및 증분 동기화| D[로컬 SQLite 인덱스]
    G --> C[제품 스트림 · RPM 버전 대조]
    D --> C
    C --> U[분류 · 패키지 업데이트 목록]
    U --> P[웹 결과 · HTML · 인쇄/PDF]
```

온라인에서는 DB 최신성 확인과 갱신을 수행할 수 있습니다. 완전한 로컬 데이터 운영은 `VEX_OFFLINE_MODE=1`로 설정하고 [폐쇄망 가이드](OFFLINE.md)에 따라 DB와 이미지를 준비합니다.

## 개발 및 검증

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
python3 -m compileall -q app.py vex_manager.py vex_index.py vex_classifier.py rpmvercmp.py
bash -n scripts/offline-export.sh scripts/offline-import-analysis.sh scripts/offline-import-target.sh
```

단위 테스트는 VEX 분류, RPM 버전 비교, 인덱스 및 동기화 동작을 검증합니다. 실제 RHEL SSH 수집·Podman 실행·인쇄는 대상 환경에서 별도 확인해야 합니다. 운영 데이터, SBOM, 보고서, 인증 정보와 이미지/DB 번들은 Git에 포함하지 않습니다.
