# kkudrok Runtime Replacement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** kkudrok의 미연결 runtime 구현을 사용자의 Go 분석기로 교체하여 기존 analyze/show에서 실행·조회한다.

**Architecture:** 기존 runtime 이름과 실행 자리를 유지한다. RuntimeAdapter가 기존 ProcessAdapter로 내장 Go 분석기를 실행하고, 내부 결과를 기존 SDK 저장 계약으로 전달한다. 커널 분석기와 공통 실행 구조는 재사용한다.

**Tech Stack:** Python >=3.11, Capstone >=5,<6, 기존 SQLite 및 PyO3, pytest/unittest.

**Spec:** [runtime 교체 설계](../specs/2026-11-12-go-runtime-integration-design.md).

**상태:** 구현 및 검증 완료. 결과와 검증 범위는 [Go 런타임 통합](../../go_runtime_integration.md)에 기록했습니다.

## Global Constraints

- 기준은 Go 원본 `c188341`, kkudrok `1790c26`. 착수 시 현재 HEAD와 변경 내용을 재확인한다.
- 기본 runtime은 사용자의 Go 분석기다. 외부 플러그인 자동 탐색이 기본 엔진을 대체하지 않는다.
- 원본 다섯 계층의 분석 결과, 계층 JSON, 부분 상태와 근거를 유지한다. 분석 중복 실행·계층 JSON 재입력은 금지한다.
- 현재 KernelDump·ISF·PodDump 입력 계약, 기존 스케줄러/worker/저장부/조회 명령을 사용한다.
- Go 입력 판독기를 유지한다. Linux x86-64 대상과 기존 정확한 버전/빌드 설정 지원 범위를 넓히지 않는다.
- SDK의 실제 record/batch/result.json 상한을 지킨다. 저장·조회 변경은 실제 Go 결과를 연결하는 데 필요한 부분으로 한정한다.
- 원본 저장소는 읽기 전용으로 유지하며 kkudrok 내부 복사본에서 통합 접점을 수정한다.
- 테스트는 kkudrok의 기존 관리 방식을 따른다. 대형 덤프와 도구체인을 제품 패키지에 포함하지 않는다.
- 작업 단위 branch, 한국어 commit 메시지, 가운데 점 금지, commit 시 push, main 병합 금지는 `../AGENTS.md`를 따른다. 이번 계획 수정에서는 commit/push하지 않는다.

## Review Focus

- 기본 runtime이 외부 설치 상태에 따라 다른 엔진으로 바뀌지 않는가: Task 3.
- 서로 다른 대상의 동일 주소/goid, 복원 상태와 실행 상태가 섞이지 않는가: Task 2/3.
- 실제 대형 함수·다량 고루틴이 기존 저장 한도를 넘거나 조회 시 전체 JSON 재로딩을 요구하는가: Task 2/4.
- 콜백 실패·입력 변경·worker 종료 때 미완성 성공을 등록하거나 다른 엔진 결과를 잃는가: Task 2/3/5.
- Windows 파일명·비ASCII 경로·4GiB offset·동시 읽기 및 종료가 실제 호스트에서 동작하는가: Task 3/5.

## 파일 역할

| 파일 | 작업 |
|---|---|
| `src/go_runtime_analyzer/` | 원본 다섯 계층과 통합 실행부를 내부 코드로 포함 |
| `src/go_runtime_analyzer/runtime_analyzer/__init__.py` | 같은 세션의 내부 모델을 전달하는 reports_ready 콜백 |
| `src/memory_analyzer/sdk/runner/runtime_adapter.py` | 미연결 반환을 Go worker 실행으로 교체 |
| `src/memory_analyzer/sdk/runner/registry.py` | 기본 runtime 등록을 위 연결부로 고정 |
| `src/memory_analyzer/sdk/integrations/go_runtime/adapter.py` | 대상별 Go 호출 및 결과 상태 집계 |
| `src/memory_analyzer/sdk/integrations/go_runtime/projection.py` | 내부 모델을 기존 SDK 기록과 검색 행으로 변환 |
| 기존 storage/query/presentation 파일 | 실제 결과 연결에 필요한 최소 호환 수정 |
| `pyproject.toml`, 기존 CI | 코드 패키징, Capstone 의존성 및 플랫폼 검증 |

## Task 1: 원본 보존과 kkudrok 내부 코드 배치

**Files:** Create `src/go_runtime_analyzer/`와 원본 6개 하위 패키지, `tests/go_runtime/`, `tests/test_go_packaging.py`. Modify `pyproject.toml`.

**Interfaces:** 기존 계층 API를 `go_runtime_analyzer.<package>` 아래에 제공한다. 별도 배포나 sys.path 조작 없이 kkudrok 설치에 포함한다.

- [x] 원본과 kkudrok의 테스트 기준선, 대표 complete/partial 입력 및 결과 해시, 분석 예산을 기록한다.
- [x] 내부 패키지 import/설치 테스트를 먼저 작성하고 실패를 확인한다.
- [x] 원본 제품 코드와 최소 검증 fixture를 이식하고 내부 import 경로를 조정한다. Capstone 의존성을 추가한다.
- [x] 원본 회귀 테스트를 내부 패키지에 맞게 연결한다. `python -m pytest tests/test_go_packaging.py tests/go_runtime -q` 실행.
- [x] 같은 입력의 결과가 유지되는지 확인한 후 작업 branch에서 한국어 commit/push한다.

**완료:** 원본 저장소 경로 없이 kkudrok 내부 Go 코드를 실행할 수 있다.

## Task 2: 기존 SDK 결과 계약에 연결

**Files:** Modify 내장 `runtime_analyzer/__init__.py`. Create `sdk/integrations/go_runtime/projection.py`, `tests/test_go_result_contract.py`. 기존 batch validation/조회는 필요한 호환 부분만 수정한다.

**Consumes:** `PreparedInput`, `RuntimeStateReport`, `CodeRecoveryReport`, `ArtifactReport`와 SDK 대상 ID.

**Produces:** `reports_ready(prepared, runtime, code, artifacts)` 콜백과 기존 `ResultBatch` 기록. 콜백은 다섯 JSON 저장 뒤 reader close 전 한 번 호출한다.

- [x] 동일 모델 전달, 각 계층 한 번 실행, 콜백 없는 기존 동작, 실패 시 출력 정리 테스트를 먼저 작성한다.
- [x] 콜백을 추가하고 내부 모델을 함수·객체·고루틴별 SDK 기록으로 변환한다. 원본 JSON을 다시 읽지 않는다.
- [x] 기존 검색 테이블에 이름·주소·근거·상태를 대응시킨다. 고루틴은 기존 테이블의 배치 전달을 허용하고 대상/파일 소유권을 검증한다.
- [x] ID 충돌, 끝 제외/끝 포함 범위, 고루틴 실행 상태, 누락과 실제 바이트/offset을 검사한다. 원본 계층 JSON 5개도 그대로 저장한다.
- [x] 실제 대표 결과의 기록/배치 크기를 확인한다. 상한을 넘는 구성요소만 나누고 순서·근거를 보존하며 기존 조회에서 접근 가능하게 한다. 범용 저장·페이지 프레임워크를 선행 개발하지 않는다.
- [x] `python -m pytest tests/test_go_result_contract.py tests/test_browse_storage.py tests/test_storage.py -q`와 원본 회귀 테스트를 실행한다.
- [x] 동등성 확인 후 작업 branch에서 한국어 commit/push한다.

**완료:** Go 결과를 기존 SDK 저장부가 받아 저장하며 분석을 재실행하지 않는다.

## Task 3: runtime 자리 교체

**Files:** Modify `sdk/runner/runtime_adapter.py`, `sdk/runner/registry.py`, `tests/conftest.py`, 기존 runtime 등록 테스트. Create `sdk/integrations/go_runtime/adapter.py`, `tests/test_go_runtime_adapter.py`.

**Interfaces:** `RuntimeAdapter`는 기존 `ProcessAdapter`에 runtime 이름과 `memory_analyzer.sdk.integrations.go_runtime.adapter:GoAdapter` factory를 지정한다. worker의 `GoAdapter.run(context, memory, request) -> EngineResult`를 제공한다.

- [x] `test_default_runtime_runs_bundled_go`, `test_installed_plugin_does_not_replace_default_runtime`을 먼저 작성한다. 미연결 상태 자체가 필요한 기존 테스트는 테스트 전용 fake adapter로 분리한다.
- [x] RuntimeAdapter의 unconnected 반환을 실제 worker 실행으로 교체하고 default_registry가 이를 직접 등록하도록 바꾼다. 명시적인 사용자 정의 registry API는 유지한다.
- [x] context의 각 core/manifest로 Go 분석을 호출한다. SDK 대상과 PID/starttime을 대조하고 Windows에서도 유효한 `p{pid}_s{ticks}` 폴더를 사용한다.
- [x] Task 2의 콜백으로 결과를 전달하고 실제 complete/partial/unsupported/failed를 반환한다. 미발견·입력 누락·프로필 미지원·예산 소진·오류를 구분한다.
- [x] 커널과 동시 실행, 다중 대상 격리, 입력 변경, runtime 실패 시 커널 결과 보존을 테스트한다.
- [x] `python -m pytest tests/test_go_runtime_adapter.py tests/test_parallel_runner.py tests/test_pipeline_query.py -q` 실행.
- [x] 실제 기본 runtime 실행을 확인한 후 작업 branch에서 한국어 commit/push한다.

**완료:** 기본 kkudrok analyze의 runtime 단계가 사용자의 Go 분석기를 실행한다.

## Task 4: 기존 조회 화면에서 결과 확인

**Files:** Create `tests/test_go_runtime_views.py`. Modify 기존 query/presentation의 실제 호환 지점 및 설명 문구.

**Consumes:** Task 3이 저장한 결과 묶음. 조회 중 Go 분석기를 다시 실행하지 않는다.

- [x] 기존 show code/objects/goroutines/process/capabilities의 함수·주소·goid·상태 필터, 스택과 원문 근거 조회 테스트를 작성한다.
- [x] 실제 결과가 표시되지 않는 필드 대응만 수정한다. 기존 명령과 옵션을 우선 사용한다.
- [x] 부분 복원과 빈 결과, 미지원과 오류, 생성 코드와 원본 소스, 정적 코드와 실행 이력을 구분한다.
- [x] `python -m pytest tests/test_go_runtime_views.py tests/test_saved_views.py tests/test_presentation.py tests/test_pipeline_query.py -q` 실행. 기존 커널 결과와 이전 저장 묶음도 조회한다.
- [x] 저장→조회 대응 확인 후 작업 branch에서 한국어 commit/push한다.

**완료:** 사용자가 기존 kkudrok 화면에서 자신의 Go 분석 결과를 확인한다.

## Task 5: 동등성·플랫폼·설치 검증

**Files:** Create `tests/test_go_runtime_equivalence.py`, `tests/test_go_runtime_platform.py`. Modify 기존 CI와 구현 완료 후 README/계약 문서/CHANGELOG.

- [x] 동일 입력·Capstone·분석 예산에서 원본 c188341과 이식본을 실행한다. Go 1.26.10/1.27.3 및 complete/partial 캡처를 비교한다.
- [x] 다섯 계층 결과를 대조한다. 큰 파일은 스트리밍 해시를 우선 사용하고 출력 경로만 제한적으로 정규화한다. 상태·사유·주소·관계·근거의 차이는 해결한다.
- [x] SDK 저장/조회가 원본의 함수·고루틴·객체·아티팩트·바이트를 보존하는지 확인한다.
- [x] Windows/Linux/macOS에서 설치된 패키지의 실행을 확인한다. Windows의 실제 파일 읽기·4GiB offset·한글 경로·동시 읽기/close·timeout/취소를 검사한다.
- [x] 전체 pytest, 기존 lint/Rust 검사, wheel build를 수행한다. 깨끗한 환경에서 원본 저장소 없이 기본 analyze/show를 실행한다.
- [x] 같은 입력으로 시간·메모리·디스크 변화도 확인하고 검증 범위를 기록한다.
- [x] ponytail-review로 연결부의 중복·불필요한 복잡성을 검토하고 실제 구현에 맞춰 문서를 마무리한다.
- [x] 작업 branch에서 한국어 commit/push하며 main 병합은 하지 않는다.

**최종 완료:** kkudrok의 runtime 자리에 사용자의 Go 분석기가 들어가 기본 명령으로 실행되고, 기존 결과와 동등한 내용을 저장·조회한다.

## 실행 순서

**내부 코드 배치 → 결과 계약 연결 → runtime 교체 → 기존 조회 확인 → 동등성 및 플랫폼 검증** 순서로 진행한다. 각 작업은 검증된 앞 작업 커밋을 기반으로 별도 branch에서 수행한다. 독립 Go 제품, 자동 플러그인 선택 정책, 새로운 범용 저장/조회 체계를 만드는 작업으로 범위를 넓히지 않는다.
