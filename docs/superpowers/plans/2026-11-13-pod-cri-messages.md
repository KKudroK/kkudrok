# Pod CRI Messages Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** `kkudrok show pod namespace/name cri`로 저장된 Pod별 CRI 메시지와 원본 근거를 조회한다.

**Architecture:** 기존 Pod 목록의 메타데이터 해석을 재사용해 UID를 결정한다. SQLite의 matched CRI 링크를 페이지 단위로 조회하고, 해시가 검증된 레코드/상세 JSON에서 메시지를 읽어 요약한다. CLI와 SDK는 같은 조회 함수를 사용한다.

**Tech Stack:** 기존 Python, argparse, sqlite3, pytest, Ruff. 새 의존성 없음.

**Spec:** `docs/superpowers/specs/2026-11-13-pod-cri-messages-design.md`

## Global Constraints

- 기준 커밋 `5a837f6`; 구현 시 별도 `feat/pod-cri-messages` 브랜치를 만든다.
- 커널/Go 분석기, CRI 디코더, 중복 통합/Pod 매핑 로직과 DB 스키마는 변경하지 않는다.
- 원본 덤프나 클러스터를 읽지 않고 저장된 DB/레코드/등록된 상세 JSON만 읽는다. 조회는 읽기 전용이다.
- `show pods`의 현재 출력과 집계 의미를 유지한다. 인덱스가 사용 가능할 때 새 목록 total은 해당 Pod의 cri_count와 같다.
- `NOT SAVED`와 관측 수 0, wire-present 필드와 schema_defaults를 구분한다.
- namespace/name은 정확 일치로 선택하며 UID가 다른 Pod를 임의로 합치지 않는다.
- 테스트와 덤프는 Git 제외 상태로 유지한다. 후속 요청으로 구현이 승인되었다. 커밋/push는 별도 요청 전까지 실행하지 않는다.

## Review Focus

- 기본 100개 페이지 밖의 Pod와 동일 이름/다른 UID: 전체 inventory에서 정확히 선택한다. Task 1.
- 다중 Pod 목록 응답과 직접 식별자 없는 응답: 표시를 위해 매핑 범위를 넓히지 않는다. Task 2.
- 누락/변조된 근거 및 구형 index: 0건 또는 재색인으로 숨기지 않는다. Task 2.
- 길거나 제어문자가 포함된 문자열 및 반복 protobuf 필드: 표는 안전하게 줄이고 JSON은 저장 값을 보존한다. Tasks 2/3.
- 해시 축약 충돌과 pagination: 표시 ID와 순서가 페이지에 따라 바뀌지 않는다. Tasks 2/3.

## 파일 구성

| 파일 | 책임 |
|---|---|
| 수정 `src/memory_analyzer/sdk/query/pods.py` | 전체 저장 Pod inventory 재사용, selector/UID 해석 |
| 신규 `src/memory_analyzer/sdk/query/cri.py` | CRI SQL 조회, 근거 읽기, 대상 연결 및 QueryResult 조립 |
| 신규 `src/memory_analyzer/sdk/query/cri_summary.py` | 저장된 typed protobuf의 순수 요약 함수 |
| 수정 `src/memory_analyzer/sdk/query/reader.py` | pod category 라우팅 및 허용 필터 검증 |
| 수정 `src/memory_analyzer/cli.py` | show pod 인수 파서 |
| 수정 `src/memory_analyzer/presentation/browse.py` | Pod 머리말과 CRI 표 열 표시 |
| 로컬 `tests/test_pod_cri.py`, 기존 `tests/test_pods.py` | 새 기능과 기존 출력 회귀 검증 |

QueryFilter/QueryResult의 기존 필드로 표현 가능하므로 contracts.py는 변경하지 않는다.

### Task 1: 기존 Pod inventory 재사용과 정확한 대상 선택

**Files:** `sdk/query/pods.py`, 로컬 `tests/test_pod_cri.py`, `tests/test_pods.py`.

**Interfaces:**
- `load_pod_inventory(reader) -> tuple[dict[str, dict], dict]`: UID별 기존 Pod 행 전체와 CRI index state. 이름 충돌과 cri_count를 기존과 동일하게 계산한다.
- `resolve_pod(pods: dict[str, dict], selector: str | None, pod_uid: str | None) -> dict`: 유일하게 선택된 Pod 행 또는 설계에 명시한 SDKError.
- 기존 `query_pods(reader, f, run_status)`는 loader를 사용하되 결과/안내문 계약을 유지한다.

- [x] 로컬 회귀 테스트 작성: `test_resolve_named_pod`는 demo/cri-a의 정확한 UID,
  `test_resolve_uid_without_names`는 이름 없는 UID 선택을 검증한다.
- [x] `test_ambiguous_name_requires_uid`는 동일 이름의 두 UID에서 ambiguous_pod,
  `test_name_uid_disagreement`는 conflicting_pod_selector를 검증한다.
- [x] `test_resolve_beyond_first_inventory_page`는 101번째 Pod 선택,
  `test_inventory_refactor_preserves_results`는 기존 전체 records/detail_payload의 동일성을 검증한다.
- [x] 실행: `uv run pytest -q tests/test_pod_cri.py tests/test_pods.py`.
  Expected: 새 helper 부재로 새 테스트 FAIL, 기존 inventory 테스트 PASS.
- [x] 기존 metadata/count 집계를 loader로 추출하고 순수 selector 해석을 구현한다.
  입력 미지정/잘못된 형식/미존재도 설계의 오류 코드로 구분한다.
- [x] 같은 명령으로 PASS 확인. 실패 fixture 자체를 고쳐 기대값을 약화하지 않는다.

### Task 2: 저장된 CRI 메시지의 SDK 조회와 요약

**Files:** 신규 `sdk/query/cri.py`, `sdk/query/cri_summary.py`; 수정 `sdk/query/reader.py`; 로컬 `tests/test_pod_cri.py`.

**Interfaces:**
- Task 1의 `load_pod_inventory`/`resolve_pod`를 사용한다.
- `summarize_cri(method: str, message_type: str, message: dict) -> str`: 관측 필드만 사용한 DETAILS. 대상 컨테이너 추정이나 메모리 분석을 하지 않는다.
- `query_pod_cri(reader, f: QueryFilter, run_status: str) -> QueryResult`: category='pod', section='cri' 계약. records/detail_payload는 설계의 JSON 계약을 따른다.
- 기존 `ResultReader.record(record_id)`/`detail(relative, pointer)`를 사용한다.

- [x] `test_pod_cri_total_matches_inventory`에서 중복 표현 4개/관측 2개인 요청·응답 fixture의
  total=2와 각 행의 representations 2개, full observation_id, request_observation_id 보존을 검증한다.
- [x] `test_response_container_uses_verified_request`는 같은 method/Pod의 저장된 요청 연결만 사용하고,
  연결 ID가 없거나 다른 Pod/method이면 컨테이너가 미확정임을 검증한다.
  연결 ID가 있지만 참조 레코드가 없으면 missing_record 오류를 검증한다.
- [x] `test_list_response_keeps_message_scope`는 여러 Pod를 포함하는 한 메시지가 선택 Pod에서 한 행이며
  다른 Pod 컨테이너들을 CONTAINER로 표시하지 않음을 검증한다. 링크의 matched 기준은 inventory와 같다.
- [x] `test_summary_distinguishes_defaults`는 stdout=26 bytes만 관측된 응답에서
  exit_code와 stderr 기본값을 DETAILS에 넣지 않음을 검증한다.
  `test_summary_preserves_repeated_cmd`는 cmd=['sh','-c','id'] 순서를 검증한다.
- [x] `test_unavailable_vs_empty_cri_index`, `test_legacy_cri_record`,
  `test_cri_detail_integrity_failure`로 구형/미등록/변조/깨진 포인터 처리와 무변경을 검증한다.
- [x] `test_cri_pagination_and_id_collisions`는 한 페이지씩 조회해도 정렬/표시 ID가 같고,
  같은 첫 12자리 해시를 가진 관측의 표시 ID가 구분됨을 검증한다.
- [x] 실행: `uv run pytest -q tests/test_pod_cri.py`.
  Expected: 새 category/함수 부재로 FAIL.
- [x] `reader.query()`의 selector/section 허용 범위를 pod에만 확장한다. 기존 공통
  pagination 검증 후 category='pod'를 새 조회 함수로 전달하고 section='cri' 및
  설계에 없는 필터를 검증한다. 기존 Browser 라우팅/기존 category 동작은 유지한다.
- [x] SQL로 선택 UID의 matched 링크 count/page를 조회한다. method, Request/Response,
  observation_id로 정렬한다. 상세와 요청 레코드는 페이지에 필요한 것만 읽고 reader 캐시를 사용한다.
- [x] 설계 표에 해당하는 method별 typed/wire-present 필드 요약과 명시적 fallback을 구현한다.
  컨테이너 표시 근거와 직접 관측/요청 상속을 JSON에서 구분한다. 식별자 그래프는 다시 만들지 않는다.
- [x] unknown/incomplete index는 NOT SAVED, available+empty는 0으로 반환한다.
  구형 관측은 primary source reference를 사용하고 저장된 집계를 변경하지 않는다.
- [x] 실행: `uv run pytest -q tests/test_pod_cri.py tests/test_pods.py`.
  Expected: PASS. 원본 입력 경로를 찾을 수 없는 fixture에서도 조회 성공, DB/상세 해시 동일.

### Task 3: CLI 연결과 실제 저장 결과 검증

**Files:** `cli.py`, `presentation/browse.py`, 로컬 `tests/test_pod_cri.py`.

**Interfaces:** Task 2의 QueryFilter/QueryResult 계약과 기존 render_json/table/safe_text를 사용한다.

- [x] `test_cli_pod_cri_selectors`에서 이름 명령과 UID-only 명령 모두 동일 Pod/관측을 조회하는지 확인한다.
  selector 누락, namespace 누락, 이름/UID 불일치도 검증한다.
- [x] `test_cli_pod_cri_json_and_controls`는 JSON을 파싱할 수 있고 전체 저장 문자열/ID가 보존되며,
  터미널에는 원본 ESC/개행 명령 문자열을 실행 가능한 제어문자로 내보내지 않음을 검증한다.
- [x] `test_cli_pod_cri_missing_index`는 NOT SAVED를 표시하며 0 observations와 혼동하지 않음을 검증한다.
  `test_cli_pod_cri_partial_run_exit`는 기존 규약대로 partial run에서 exit 2이면서 유효한 목록을 표시한다.
- [x] 실행: `uv run pytest -q tests/test_pod_cri.py`.
  Expected: show pod parser/렌더 연결 부재로 FAIL.
- [x] 별도 show pod parser를 추가한다. optional selector와 required section='cri', --pod-uid,
  기존 pagination/common 부모 parser를 사용한다. 요청은 기존 QueryFilter 경로로 전달한다.
- [x] browse renderer에 선택 Pod 머리말과 ID/METHOD/TYPE/CONTAINER/DETAILS 열을 추가한다.
  표 이외 데이터는 JSON에 유지한다. AVAILABLE/NOT SAVED와 관측 수 표시를 구분한다.
- [x] 실행: `uv run pytest -q`; `uv run ruff check src/memory_analyzer tests/test_pod_cri.py tests/test_pods.py`; `git diff --check`.
  Expected: 전체 테스트 PASS, Ruff/공백 오류 없음.
- [x] 실제 fixture의 새 조회 명령을 터미널과 --json으로 실행한다:

  ```bash
  CASE=/Users/choseong-yur/Desktop/dir/BoB/Project/7.tools/Analyzer/test/cri_observations_20261113_003230
  uv run kkudrok show pod cri-observe-20261113/cri-observer cri --out "$CASE/analysis_cri_fixed"
  uv run kkudrok show pod --pod-uid 94bb4d66-aa27-4249-80cd-d8765cecf5f5 cri --out "$CASE/analysis_cri_fixed" --json
  ```

  Expected: 총 6행. ContainerStatus/PodSandboxStatus/ExecSync 각각 Request 1, Response 1.
  ExecSync stdout=26 bytes, exit_code 기본값을 실제 관측으로 표시하지 않음.
  기존 show pods CRI=6과 일치하며 원본 표현 12개와 요청/응답 3쌍 근거 보존.
- [x] 조회 전후 결과 DB/파일 해시가 같고 원본 덤프 접근이 없음을 확인한다.
  실제 덤프를 다시 분석하거나 oracle을 제품 입력으로 사용하지 않는다.
- [x] Ponytail 검수와 한 차례 독립 코드 리뷰 후 중요한 발견은 실패 테스트로 재현해 수정한다.
- [x] 최종 변경/검증/명령을 보고한다. 테스트·덤프를 stage하지 않는다.
  이후 명시적 커밋 요청이 있을 때만 한국어 커밋 메시지로 해당 브랜치에 commit/push하며 main에 병합하지 않는다.

## 자체 검토

설계의 선택 규칙은 Task 1, 데이터/근거/호환성/요약 계약은 Task 2,
출력/CLI/실제 결과 검증은 Task 3에 대응한다. 공유 함수와 QueryFilter 필드 이름은
세 작업에서 동일하며, Review Focus의 다섯 항목은 각 작업의 테스트에 포함했다.
진행 방식은 이 세 작업을 같은 세션에서 순서대로 구현한 뒤 독립 리뷰 한 번을 받는 방식을 제안한다.

## 구현 및 검증 결과

승인된 후속 요청에 따라 `feat/pod-cri-messages`에서 세 작업을 완료했다.
테스트·검증 로그는 Git 제외 경로 `.superpowers/sdd/2026-11-13-pod-cri-messages/`에 보존한다.
새 회귀 테스트와 기존 inventory 스냅샷은 `tests/test_pod_cri.py`,
`tests/pod_cri_inventory_baseline.json`에 있으며 Git 제외 상태다.

- 최종 전체 테스트: `uv run pytest -q` — 1191 tests, 579 subtests 통과.
- 기능 및 기존 Pod 회귀: `uv run pytest -q tests/test_pod_cri.py tests/test_pods.py` — 126 통과.
- `uv run ruff check src/memory_analyzer tests/test_pod_cri.py tests/test_pods.py`, `git diff --check` 통과.
- 실제 저장 결과: 6개 관측, 12개 원본 표현, 응답 연결 3개; ExecSync stdout 26 bytes.
  기본값 exit_code=0은 JSON의 schema_defaults로 유지하고 요약에는 표시하지 않았다.
- 실제 결과 파일 77개의 조회 전후 해시가 동일했고, 조회의 근거 파일 접근은 저장된
  analysis.db, records/details.jsonl, 등록된 evidence.json으로 한정됨을 확인했다.
- Ponytail 검수에서 불필요한 복잡성 지적은 없었다. 독립 검수의 고아 matched 링크와
  ContainerStatsResponse 직접 대상 누락은 실패 테스트로 재현한 뒤 수정했다.
- 유효한 partial 실행은 기존 CLI 계약인 exit 2, 잘못된 selector는 SDK 오류 exit 1을 유지한다.
- 커밋/push/merge는 실행하지 않았다. 브랜치와 작업트리, 검증 자료를 그대로 보존한다.
