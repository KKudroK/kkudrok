# 내장 Go 런타임 분석기

kkudrok의 기본 `runtime`은 Runtime-Analyzer-Integrate를 내장한 `go_runtime_analyzer`입니다. 최초 기준은 `c188341`이며, 함수 복원과 관련 native CLI 옵션은 `f0e1263`으로 갱신했습니다. `pip install .` 또는 이 브랜치에서 만든 wheel을 설치하면 커널 분석기와 Go 분석기를 함께 설치합니다. Capstone 5.x도 의존성으로 설치합니다. 별도 Go 분석기 저장소, Go SDK, WSL은 분석 실행에 필요하지 않습니다.

## 실행과 지원 범위

기존 `kkudrok analyze` 입력과 명령을 사용합니다. KernelDump 디렉터리, ISF, PodDump manifest와 Core의 기존 필수 입력 계약은 유지합니다. 두 분석기는 기존 스케줄러에서 별도 worker로 실행하며, Go worker 안에서는 대상을 순서대로 처리합니다. 실패한 대상과 성공한 대상은 따로 기록합니다.

실행 호스트와 분석 대상은 구분합니다. 대상은 **Linux x86-64 PodDump schema 2**입니다. 정확한 런타임 내부 구조 프로필은 **Go 1.26.10, Go 1.27.3**, `GOOS=linux`, `GOARCH=amd64`, `GOAMD64=v1`, `CGO_ENABLED=0`, `-compiler=gc`, `-buildmode=exe`, 기본 GOEXPERIMENT 조합입니다. BuildInfo에서 다른 버전을 식별할 수 있다는 사실은 그 버전의 고루틴이나 힙을 분석할 수 있다는 뜻이 아닙니다. 미지원, 미수집, 예산 소진, 파싱 오류는 원본 상태와 사유를 남깁니다.

기본 registry는 내장 `RuntimeAdapter`를 직접 선택합니다. 설치된 `kkudrok.analyzers` entry point가 기본 엔진을 대체하지 않습니다. SDK에서 사용자가 registry를 명시하는 확장 방식은 유지합니다.

## 결과 보존과 조회

대상별 `details/runtime/p<PID>_s<STARTTIME>/`에 원본 5개 파일을 저장합니다.

- `memory-input.json`
- `metadata.json`
- `runtime-state.json`
- `code-reconstruction.json`
- `artifacts.json`

입력, 런타임 상태, 코드, 아티팩트는 한 분석 세션에서 생성합니다. `reports_ready`가 동일한 모델을 reader가 닫히기 전에 받아 SDK 배치로 변환합니다. 계층 JSON을 다시 입력하거나 분석을 반복하지 않습니다. 전체 IR와 데이터흐름은 원본 코드 JSON에 보존하고, 기존 조회에 필요한 함수별 코드와 근거는 독립된 기록으로 저장합니다.

함수와 객체 ID에는 Core 입력 ID를 포함합니다. 함수의 끝 제외 범위는 검색 DB의 끝 포함 범위로 변환합니다. 바이트에는 원본 Core offset을 보존하고 누락을 0으로 채우지 않습니다. 고루틴의 `_Gwaiting` 같은 실행 상태와 `partial` 같은 복원 상태는 별개입니다. 주소와 goid가 누락되면 관측하지 않은 값을 만들어 넣지 않습니다.

```sh
kkudrok show code --engine runtime --out output
kkudrok show code <함수ID> pseudo --out output
kkudrok show code <함수ID> asm --out output
kkudrok show code <함수ID> bytes --out output
kkudrok show objects --engine runtime --out output
kkudrok show goroutines --goid 7 --out output
kkudrok show process 42 frames --engine runtime --out output
kkudrok show process 42 types --engine runtime --out output
kkudrok show capabilities --engine runtime --out output
```

`--json`은 저장된 구조를 출력합니다. 큰 코드 표현과 프로세스 관측은 기존 `--limit`과 `--offset`으로 조회합니다. 분할된 표현의 `component`는 원래 표현의 JSON Pointer, `offset`은 문자열의 문자 위치 또는 배열의 항목 위치입니다. 고루틴 상세 파일은 최대 100개씩 묶어 원본 런타임 JSON 전체를 읽지 않고 스택을 조회합니다. 생성 의사코드는 원본 소스나 실행 이력이 아니며 이 구분을 결과에 명시합니다.

함수 복원 처리량은 함수별로 제한하며 같은 함수의 재분석에는 누적합니다. 입력 읽기와 함수 수 제한은 전체 기준이고, 전체 작업량에는 기본 20,000,000 단위 상한을 적용합니다. 이 수치는 시간이나 메모리 사용량의 상한이 아닙니다. 한 함수가 한도에 도달해도 다른 함수의 처리는 이어가며, 전체 상한에 도달하면 해당 중단 사유를 남깁니다. `kkudrok show code <함수ID> control_flow --out output --json`에서 함수별 `budget`과 `budget_events`를 확인할 수 있습니다. 전체 집계는 원본 `code-reconstruction.json`의 `budget`에 보존합니다.

## 검증 근거와 한계

원본 코드는 읽기 전용으로 유지했습니다. 첫 패키지 이식 시 94개 원본 파일은 import 경로를 되돌리면 바이트 단위로 일치했습니다. 이후 통합 콜백과 호스트 파일 처리만 수정했습니다. 출처와 원본 파일 해시는 `src/go_runtime_analyzer/UPSTREAM.txt`에 있습니다.

원본 `c188341`과 이식본을 같은 macOS arm64, Python 3.12.13, Capstone 5.0.9에서 실행했습니다. 실제 PodDump 두 건의 5개 JSON은 **10/10 SHA-256 일치**했습니다. 경로 정규화 없이 원본 파일 바이트를 비교했습니다. 수집 자체는 complete이며, 아래 제한을 둔 분석 결과는 partial입니다.

| 실제 대상 | 원본 시간 | SDK 변환 포함 시간 | 원본 최대 RSS | 변환 포함 최대 RSS | 최대 전달 배치 |
|---|---:|---:|---:|---:|---:|
| Go 1.26.10 | 10.59초 | 13.82초 | 310.1 MiB | 344.9 MiB | 5.44 MiB |
| Go 1.27.3 | 10.88초 | 13.82초 | 328.4 MiB | 346.9 MiB | 6.36 MiB |

조건은 RuntimeLimits `max_views=1000, max_depth=24`, CodeLimits `max_functions=8, max_instructions=256, max_ir_nodes=1024, max_worklist_steps=2048, max_expression_nodes=2048`입니다. 나머지는 원본 기본값입니다. 이식본 측정 커밋은 `9b61c38`입니다. 별도로 부하를 격리하지 않은 호스트에서 각 한 번 측정한 값이며 전체 kkudrok 실행이나 기본 예산의 성능 보증이 아닙니다. 확인한 코드 항목 수 7,020/7,331은 예산으로 복원이 중단된 함수도 포함하는 원본 보고서 항목 수입니다. 별도 SDK 전송 파일은 각각 24.74/25.92 MiB 추가됩니다.

합성 complete/partial 캡처 4건의 원본 20개 보고서 의미 해시도 고정해 회귀 검사합니다. 이 검사는 호스트 입력 경로 2개만 정규화합니다. 원본 회귀 테스트, 저장 및 조회, 대상 ID 격리, 입력 변경, worker 실패와 timeout/취소를 함께 검사합니다. 실제 수집 자료와 합성 캡처의 검증 범위를 혼동하지 않습니다.

Windows에서는 `stat(path)`와 `fstat(fd)`의 ctime 의미가 다른 [CPython 문제](https://github.com/python/cpython/issues/157671)를 재현했습니다. 경로 관측과 열린 파일 관측을 각각 같은 API의 기준값과 비교하도록 수정했고, 파일 교체·크기·수정 시각 및 descriptor ctime 변경 검사를 유지합니다. 한글 경로, 4 GiB 이상 offset, 동시 읽기와 close는 기존 native reader 회귀 테스트로 확인합니다.

깨끗한 macOS 가상환경에 wheel을 설치해 소스 경로 없이 기본 `analyze`와 `show process 42 identity`를 실행했습니다. 이 설치 검사의 KernelDump는 합성 자료여서 커널 주소 변환은 실패하며, Go 결과가 별도로 저장되는 것을 확인했습니다. 실제 커널 분석 기능은 기존 회귀 테스트로 검증합니다. Go 객체를 커널 자원에 자동으로 연결하는 새로운 추론은 추가하지 않았습니다.

해시와 측정 원자료는 [검증 JSON](validation/go_runtime_equivalence.json)에 있습니다. Windows 보완 커밋 `116f351`은 [CI 6개 조합](https://github.com/KKudroK/kkudrok/actions/runs/43059700438)을 모두 통과했습니다. 실제 덤프의 SDK 저장과 조회에서도 코드 항목 7,020개, 객체 1,000개, 고루틴 19개 및 원본 바이트 조회를 확인했으며 최종 입력 해시는 일치했습니다.

최종 코드 검수에서 타입 관측의 JSON 근거 경로 오류 1건을 수정했습니다. 런타임 내부 모델에서만 유지되는 TypeCatalog는 원본 metadata.json에 포함되지 않으므로, 해당 파일을 근거로 표시하지 않고 입력 ID와 복원 주소를 유지합니다. 원본 알고리즘의 추가 감사는 수행하지 않았으며 원본 회귀와 결과 동등성으로 이식 범위를 확인했습니다.

## 함수별 처리 예산 업데이트 검증

`f0e1263`의 함수 복원 파일 13개는 패키지 import 경로를 되돌리면 원본과 일치합니다. 관련 native CLI 옵션도 가져왔으며, kkudrok의 Windows 출력 파이프 처리 보완은 유지했습니다. 통합 콜백, 파일 변경 검사, 기존 완료 요약은 이번 업데이트에서 변경하지 않았습니다.

업데이트된 원본에서 합성 complete/partial 입력 4건의 20개 보고서 해시를 새로 생성해 이식본과 비교했습니다. 이전 기준과 달라진 것은 각 입력의 `code-reconstruction.json`이며 나머지 16개 보고서 해시는 같습니다. 실제 PodDump Go 1.26.10·1.27.3 입력도 각각 다섯 보고서의 SHA-256이 원본과 일치했고 입력 Core/manifest 해시는 유지되었습니다. 각 버전에서 함수 8개를 디스어셈블하고 의사코드를 생성했습니다.

실제 비교에는 RuntimeLimits `max_views=1000, max_depth=24` 및 CodeLimits `max_functions=8, max_instructions=256, max_ir_nodes=1024, max_worklist_steps=2048, max_expression_nodes=2048`을 사용했습니다. 그 외에는 갱신된 원본 기본값을 적용했습니다. 이는 제한 설정에서의 이식 동등성 검사이며 기본 예산의 처리 성능이나 Windows 실제 실행을 검증한 결과는 아닙니다. 비교 결과와 해시는 [업데이트 검증 JSON](validation/go_function_budget_equivalence.json)에 있습니다.
