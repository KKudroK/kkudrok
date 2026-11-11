# kkudrok의 runtime 구현을 Go 분석기로 교체하는 설계

작성일: 2026-11-12. 계획 문서이며 제품 구현은 아직 하지 않았다.

## 사용자 요구

**kkudrok에 이미 있는 `runtime` 분석기 자리에 사용자가 만든 Go 분석기를 넣는다.** 기존 `kkudrok analyze`를 실행하면 `kernel`은 기존 커널 분석기, `runtime`은 해당 Go 분석기를 실행한다. Go 코드는 kkudrok에 포함하여 한 번에 설치한다.

이식 원본은 `7.tools/runtimeAnalysis/go/Runtime-Analyzer-Integrate@c188341`, 대상은 `7.tools/Analyzer/kkudrok@1790c26`이다. 착수 시 HEAD와 작업 트리를 다시 확인한다.

## 현재 구조와 교체 위치

현재 `sdk/runner/runtime_adapter.py`의 `RuntimeAdapter`는 `unconnected`만 반환한다. `default_registry()`는 외부 runtime 플러그인이 있으면 그것을 선택하고, 없으면 이 미연결 객체를 등록한다.

교체 후에는 `default_registry()`가 **항상 사용자의 Go 분석기로 연결되는 `RuntimeAdapter`를 기본 runtime으로 등록**한다. 외부 플러그인 자동 탐색 결과가 기본 runtime을 대체하지 않는다. SDK 사용자가 명시적으로 넘기는 사용자 정의 registry는 기존 API로 유지한다.

```text
kkudrok analyze
  → 기존 입력 검증 및 TargetContext
  → 기존 EngineScheduler
      ├─ kernel  → 기존 커널 분석기
      └─ runtime → 사용자의 Go 분석기
  → 기존 결과 저장부
  → 기존 kkudrok show
```

## 구현 경계

| 위치 | 변경 |
|---|---|
| `src/go_runtime_analyzer/` | 원본의 다섯 계층과 통합 실행부를 kkudrok 내부 코드로 포함. 별도 설치 패키지로 배포하지 않음 |
| `sdk/runner/runtime_adapter.py` | 미연결 반환을 실제 Go 작업 실행으로 교체. 기존 `ProcessAdapter`를 사용 |
| `sdk/runner/registry.py` | 기본 runtime을 위 연결부로 고정 |
| `sdk/integrations/go_runtime/` | worker 내부에서 대상별 Go 분석을 호출하고 기존 SDK 결과 계약으로 변환 |
| `pyproject.toml` | 내부 코드 패키징 및 `capstone>=5,<6` 의존성 추가 |
| 기존 저장·조회 코드 | 실제 Go 결과를 받는 데 필요한 호환 수정만 수행 |

`RuntimeAdapter`는 `ProcessAdapter`의 얇은 하위 클래스로 구성한다. 생성자는 `super().__init__("runtime", "memory_analyzer.sdk.integrations.go_runtime.adapter:GoAdapter")`에 해당하는 설정만 수행한다. 실제 worker의 `GoAdapter.name`도 `runtime`이다. 새로운 엔진 이름이나 사용자 명령을 만들지 않는다.

## 입력과 분석 실행

- 기존 `TargetContext.processes`의 `core_path`, `manifest_path`, `target_id`, `core_input_id`를 사용한다. Go 입력의 PID/starttime이 SDK 대상과 같은지 확인한다.
- Go의 `memory_input`과 최근 수정한 플랫폼 호환 읽기를 그대로 사용한다. 원본 manifest 검증, 누락 사유, 확보 바이트, 입력 변경 감지를 보존한다.
- 원본의 `memory_input → runtime_metadata → runtime_state → code_reconstruction → artifact_extraction` 처리와 분석 예산을 유지한다.
- 기존 스케줄러가 커널과 runtime을 병렬 실행한다. Go worker 안에서는 프로세스 대상을 순차 분석하고 대상마다 모델과 reader를 정리한다.
- 현재 kkudrok의 KernelDump·ISF·PodDump 입력 계약을 유지한다.
- 출력은 worker에 주어진 `details/runtime/` 아래에 둔다. 대상 폴더는 Windows에서도 사용할 수 있는 `p{pid}_s{starttime_ticks}`를 사용하며 DB의 원래 대상 ID는 유지한다.
- Go 분석기는 직접 화면을 출력하지 않는다. 진행 표시와 최종 출력은 기존 kkudrok이 담당한다.

## 결과 연결

Go 통합 API는 현재 요약만 반환하므로, 내부 모델을 연결부에 전달할 선택적 `reports_ready(prepared, runtime, code, artifacts)` 콜백을 추가한다. 계층 계산 및 기존 JSON 저장 뒤, 마지막 입력 검사와 reader close 전에 한 번 호출한다. 콜백 없는 호출은 기존 동작을 유지한다.

콜백은 같은 분석에서 얻은 내부 모델을 기존 `EngineResult`, `EvidenceRecord`, `ResultBatch`, `CapturedBlob`, `Capability`로 변환한다. 분석을 다시 실행하거나 계층 JSON을 재입력하지 않는다. 모델을 변경하지 않으며, 콜백 실패는 기존 실패·출력 정리 경로로 전달한다.

| Go 결과 | 기존 kkudrok 연결 |
|---|---|
| 버전 및 계층 상태 | 대상 관측, 기능별 지원 상태, 진단 |
| 함수·주소·asm·의사코드·CFG | 코드 검색 및 표현 테이블 |
| 고루틴과 스택 | 기존 고루틴 검색 및 상세 조회 |
| 객체·타입·참조 | 객체 및 근거 기록 |
| 파일·네트워크 등의 아티팩트 | 대상 관측 및 원래 관계·근거 기록 |
| 실제 확보 바이트 | 원본 주소·file offset·입력 ID를 유지한 blob |

다섯 계층 JSON은 대상별로 그대로 저장한다. SDK에서는 함수·객체·고루틴 단위로 결과를 전달하고 전체 대형 JSON을 다시 로드하지 않는다. 저장 규약의 64MiB 기록, 128MiB/10,000항목 배치 및 16MiB 완료 목록 제한을 지킨다. 고루틴은 기존 테이블을 배치 허용 목록에 추가하는 최소 수정으로 전달한다.

실제 결과가 제한을 넘으면 해당 함수/표현/스택의 구성요소를 나누어 원래 순서와 근거를 보존한다. 저장·조회 수정은 이식 테스트에서 드러나는 경계에 한정한다. 범용 chunk 프로토콜, 새로운 페이지 API나 CLI 옵션을 먼저 만드는 것을 이식의 선행 조건으로 두지 않는다.

검색용 ID에는 대상과 입력을 포함하여 같은 주소나 goid를 다른 프로세스 결과와 합치지 않는다. Go의 끝 제외 주소 범위는 SDK의 끝 포함 범위로 정확히 변환한다. 고루틴의 복원 상태와 실제 실행 상태(`fields.state_name`)를 구분한다. 커널 process 행을 중복 생성하지 않는다.

## 상태와 지원 범위

정상 연결 후에는 현재의 `runtime_pending_integration`을 기본 결과로 반환하지 않는다. 실제 분석의 complete/partial/unsupported/failed와 기능별 누락·읽기 오류·파싱 오류·예산 소진을 구분해 전달한다. Go 버전 미발견을 비-Go 프로그램이라는 확정으로 바꾸지 않는다. 부분 복원의 원래 상태와 이유는 기록에 보존한다.

기존 worker의 시간 초과·취소·오류 격리와 SDK 입력 해시 검증을 재사용한다. 한 엔진 실패가 다른 엔진의 확정 결과를 버리지 않도록 한다. 여러 대상의 일반 파싱 오류는 대상별로 기록한다. 입력 변경이나 전달 실패를 정상 성공으로 처리하지 않는다.

현재 분석 대상은 Linux x86-64 PodDump다. 런타임 내부 구조 지원은 검증된 `go1.26.10`, `go1.27.3`과 기존 빌드 설정 조건을 유지한다. 버전 라우팅 범위와 내부 구조 지원 범위를 동일하게 표시하지 않는다. 실행 호스트는 Windows/Linux/macOS에서 별도로 검증한다.

## 완료 기준

1. 기본 `kkudrok analyze`의 runtime 단계가 사용자의 Go 분석기를 실제 실행한다. 외부 플러그인 설치 여부가 기본 엔진 선택을 바꾸지 않는다.
2. 같은 core·manifest·분석 예산에서 원본과 이식본의 다섯 계층 결과가 동등하다. 출력 경로 외의 주소·상태·사유·근거 차이는 해결해야 한다.
3. 기존 `show code`, `show objects`, `show goroutines`, 프로세스 화면에서 저장된 결과를 조회한다.
4. 누락·부분 복원·미지원·다중 대상·대형 결과·입력 변경·worker 실패를 검사한다.
5. Windows/Linux/macOS에서 설치와 실행을 확인한다. Windows에서는 한글/공백 경로, 4GiB 초과 offset, 동시 읽기/close, 작업 종료를 실제로 실행한다.
6. 기존 커널 분석과 저장 결과 조회가 유지된다. 원본 Go 저장소 없이 설치된 kkudrok만으로 동작한다.
