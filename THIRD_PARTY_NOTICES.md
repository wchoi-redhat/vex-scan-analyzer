# 외부 구성요소 및 데이터

- `static/vendor/bootstrap/`: Bootstrap. 해당 디렉토리의 `LICENSE`(MIT)를 보존합니다.
- `static/vendor/bootstrap-icons/`: Bootstrap Icons. 해당 디렉토리의 `LICENSE`(MIT)를 보존합니다.
- `tests/fixtures/`: Red Hat CSAF VEX 공개 문서에서 추린 테스트 데이터입니다. 원본 문서의 출처·권리 정보는 JSON의 `document` 메타데이터를 참고합니다. 원본 위치는 `https://security.access.redhat.com/data/csaf/v2/vex/<연도>/<소문자-CVE-ID>.json` 형식입니다. 데이터는 테스트 당시 스냅숏이며 최신 취약점 판정에 사용하지 않습니다.
- Python 의존성은 `requirements.txt`로 설치하며 각 패키지의 라이선스를 따릅니다.
- Syft와 Grype 컨테이너는 이 저장소에 포함하지 않습니다. `registry.redhat.io`에서 제공하는 이미지의 이용 조건과 구성요소별 라이선스를 따릅니다.

이 안내는 프로젝트 전체에 새로운 라이선스를 부여하지 않습니다. 프로젝트 배포 라이선스는 소유자가 별도로 결정합니다.
