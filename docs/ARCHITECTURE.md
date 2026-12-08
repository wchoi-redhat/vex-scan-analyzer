# 구조와 분석 프로세스

## 구성요소

| 파일 | 역할 |
| --- | --- |
| `app.py` | Flask 화면/API, Ansible 실행, Grype 실행, 진행상황과 결과 집계 |
| `ansible/collect_sbom.yml` | 대상 OS 팩트 수집, RPM DB 스테이징, Syft 실행, 결과 회수 |
| `vex_manager.py` | VEX 전체/증분 동기화, 개별 조회, 오프라인 가져오기 CLI |
| `vex_index.py` | RHEL 판정에 필요한 VEX 내용의 SQLite 압축 저장, 세대 교체 |
| `vex_classifier.py` | 제품 스트림·패키지별 VEX 판정과 A/B/C 분류 |
| `rpmvercmp.py` | Epoch/Version/Release 비교 및 소스 RPM 처리 |
| `templates/` | 분석 대시보드와 인쇄용 HTML 보고서 |
| `static/vendor/` | 외부 CDN 없이 사용하는 Bootstrap 및 아이콘 |
| `scripts/` | 오프라인 번들 내보내기와 분석/대상 노드 가져오기 |
| `tests/` | 실제 VEX에서 추린 fixture와 단위 테스트 |

## 입력 데이터

1. **호스트명 또는 IPv4 주소**: SSH 수집 대상과 결과 파일명의 기준입니다. 현재 입력 검증은 IPv6 주소를 허용하지 않습니다.
2. **SPDX JSON SBOM**: Syft가 RPM DB에서 만든 패키지명, 설치 버전, purl, 소스 RPM 등의 정보입니다. 기존 SBOM도 선택할 수 있습니다.
3. **OS 메타데이터**: `<입력호스트>-meta.json`의 OS 버전, 아키텍처, 커널입니다. 없으면 SBOM에서 추정하며, 추정도 불가능하면 기본 RHEL 9 정보가 사용되므로 정확한 판정을 위해 다시 수집해야 합니다.
4. **Grype DB**: Podman의 `vex-scan-grype-db` 볼륨에 저장하는 취약점 후보 데이터입니다.
5. **Red Hat VEX**: `VEX_DATA_DIR/index/vex-index.db`에 저장하는 제품 스트림별 판정입니다.
6. **운영 설정**: 특히 `RHEL_STREAM`과 `VEX_OFFLINE_MODE`가 판정 기준 및 네트워크 사용에 영향을 줍니다.

## 단계별 처리

1. 입력 검증 후 진행상황을 등록합니다.
2. 수집을 선택하면 Ansible이 SSH로 대상에 접속합니다. RPM DB만 임시 디렉토리에 복사하고 `registry.redhat.io/hi/syft:latest`로 읽습니다.
3. SBOM과 OS 메타데이터를 분석 노드에 저장하고 대상의 임시 수집 디렉토리를 정리합니다. 화면에는 파일 저장 진행상황도 표시됩니다.
4. 분석 노드의 `registry.redhat.io/hi/grype:latest`가 대상 RHEL 메이저 버전을 지정해 SBOM에서 CVE × 패키지 후보를 찾습니다.
5. 온라인의 전체 VEX 인덱스가 오래되었다면 설정에 따라 증분 동기화를 기다립니다. 제한 시간을 넘으면 현재 데이터로 진행합니다. 폐쇄망에서는 로컬 DB만 사용합니다.
6. 각 고유 CVE의 VEX를 로컬 인덱스에서 읽습니다. 불완전한 온라인 인덱스에 없는 CVE는 개별 조회할 수 있습니다. 미완성 오프라인 인덱스의 누락은 미확인으로 남깁니다.
7. 대상 제품 스트림을 선택하고 바이너리 패키지명, 필요 시 소스 RPM 이름으로 대조합니다. RPM EVR 규칙으로 설치/수정 빌드를 비교합니다.
8. 전체 매치를 A/B/C로 분류하고 고유 CVE 및 패키지별 수정 버전을 집계합니다. VEX 전용 필터는 상세 목록에 적용하며 전체 요약 집계는 유지합니다.
9. 결과를 브라우저에 보내고 동일 결과로 HTML 보고서를 생성합니다. PDF는 브라우저 인쇄 기능으로 저장합니다.

## API 개요

| 메서드와 경로 | 용도 |
| --- | --- |
| `GET /` | 대시보드, 저장된 SBOM 선택 |
| `POST /api/analyze` | 분석 실행; 완료까지 요청이 유지됨 |
| `GET /api/analyze-progress/<progress_id>` | 진행상황 조회 |
| `POST /api/sync-vex` | VEX DB 동기화 |
| `POST /api/report/html` | 분석 결과로 인쇄용 HTML 렌더링 |

API는 웹 UI를 위한 내부 인터페이스이며 별도 인증이 없습니다. 신뢰할 수 있는 관리망에서 사용하고 외부 제공 시 인증과 TLS를 적용한 프록시를 구성합니다. 프로세스 메모리의 진행상황은 재시작하면 사라집니다. 동일 대상의 수집은 공통 임시 경로를 사용하므로 동시에 실행하지 않습니다.

## 네트워크와 데이터 경계

- 온라인: 대상 SSH, Red Hat 레지스트리 이미지 접근, Grype DB 갱신, Red Hat VEX 전체/증분/필요 시 개별 문서 조회가 가능합니다.
- 오프라인: 대상 SSH는 계속 필요합니다. 컨테이너 네트워크와 이미지 pull, Grype DB 갱신, VEX 외부 조회는 비활성화합니다.
- 설치용 Python 패키지와 OS RPM은 이미지와 별개입니다. 폐쇄망에는 wheelhouse와 내부 RHEL 저장소를 준비합니다.
- SBOM에는 설치 소프트웨어 및 시스템 정보가 포함됩니다. 실행 중 생성되는 SBOM, Ansible 로그, DB, 보고서는 운영 데이터로 관리합니다.
