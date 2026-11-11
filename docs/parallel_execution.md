# 커널·Go 런타임의 병렬 실행

입력을 검사한 뒤 커널과 런타임 작업을 함께 시작합니다. 기본 runtime은 제품에 포함된 Go 분석기입니다. 기존 analyze 명령과 저장 결과 조회 방법은 같습니다.

## 실행 순서

1. CLI가 입력 경로를 `AnalysisRequest`로 묶습니다.
2. `build_target_context()`가 Core·LiME·수집 기록·ISF를 검사하고 대상 ID를 확정합니다. Core 구간과 CPU 기록을 저장합니다.
3. `EngineScheduler.run()`이 두 작업을 함께 시작합니다. 커널은 주소 변환을 준비한 뒤 기존 `kernel_worker`를 실행합니다. 내장 Go 분석기는 `engine_worker`에서 실행합니다.
4. Go 모듈은 Core만 필요한 분석을 바로 진행할 수 있습니다. LiME 가상주소 읽기를 요청하면 커널 주소 변환 준비가 끝날 때까지 해당 요청만 기다립니다. 커널의 파일·소켓·터미널 분석 전체를 기다리지 않습니다.
5. 작업이 끝나면 실행 관리부가 결과를 검사해 DB에 저장합니다. 다른 분석기는 그동안 계속 실행합니다.
6. 양쪽 결과를 저장한 뒤, 등록한 모듈에 `link_results()`가 있으면 결과 연결을 수행합니다. 연결 기능이 없으면 건너뜁니다.
7. 입력 해시를 다시 확인하고 최종 상태와 조회용 파일 목록을 저장합니다.

`analyze()` 호출 자체는 분석이 끝난 뒤 반환합니다. 내부에서 두 분석기가 함께 실행된다는 뜻입니다. `AnalysisRequest.engines`의 순서는 최종 목록 표시 순서이며, 앞 분석기의 완료를 기다리라는 뜻이 아닙니다.

## 독립 작업과 공통 준비

각 분석기는 별도의 Core 판독 상태, LiME 읽기, 주소 변환 캐시를 사용합니다. 커널 주소 변환 기준은 한 실행에서 한 번 계산하고, 완료된 설정만 공유합니다. 공통 입력 검사와 마지막 해시 검사는 유지합니다.

공유하는 준비 결과는 주소 변환 설정입니다. `prepare_kernel()`이 모든 프로세스의 동일성이나 사용자 페이지 표를 대신 확인하는 것은 아닙니다. `user_virtual_via_kernel` 읽기는 확인한 페이지 표 시작 주소가 필요합니다. PID만으로 Core와 LiME의 자료를 섞지 않습니다. 수집 시각과 입력 ID는 그대로 남깁니다.

동시에 실행할 분석 작업은 최대 두 개입니다. 작업 감시에는 Python 스레드를 사용하며, 실제 커널과 Go 분석은 각각 별도 프로세스에서 수행합니다. 모듈 내부에서 추가 작업을 만드는 경우에는 모듈 자체의 CPU·메모리 사용량도 별도로 조절해야 합니다.

## Go 모듈 연결

Go 모듈은 런타임·버전을 판별하고 고루틴, 힙, 객체, 코드, 호출 등의 해석을 담당합니다. 제품의 SDK는 입력 검사·메모리 읽기·실행·저장·조회를 담당합니다. Go 저장소의 `memory_input`에는 확보한 바이트 조각과 빠진 범위를 나누는 형식이 있습니다. 연결 모듈에서도 이 구분을 유지해야 합니다.

기본 factory는 `memory_analyzer.sdk.integrations.go_runtime.adapter:GoAdapter`입니다. 외부 entry point를 자동 탐색하지 않습니다.

`GoAdapter()`는 인자 없이 생성할 수 있어야 하며 아래 형태를 제공합니다.

```python
class GoAdapter:
    name = "runtime"

    def run(self, context, memory, request):
        # context.processes에서 대상과 Core 입력 ID 확인
        # memory.read()로 실제 바이트와 빠진 범위를 확인
        # Go 런타임 해석 후 EngineResult 반환
        ...

    # 다른 분석기의 결과와 연결할 기능이 있을 때만 구현
    def link_results(self, context, reader, request):
        # reader는 양쪽 결과가 저장된 DB를 읽기 전용으로 조회
        # 실제 근거가 있는 관계만 ResultBatch로 전달
        ...
```

SDK에서 별도 registry를 명시하면 `registry.register_process("runtime", "패키지:GoAdapter")`로 사용자 정의 분석기를 연결할 수 있습니다. 기본 설치에는 별도 등록 과정이 없습니다.

런타임 작업에 전달하는 `request.output_dir`는 전체 결과 폴더의 `details/runtime/`입니다. 자체 파일은 이 폴더 안에 저장하고 완성된 파일만 `detail_files`로 반환합니다. 커널 파일이나 공통 DB를 직접 수정하지 않습니다. `context`의 대상 ID는 공통 실행과 같습니다.

## 결과 전달과 저장

모듈은 `EngineResult`의 `batches`로 상세 기록·실제 바이트·검색용 행을 전달합니다. 작업 프로세스가 배치를 하나씩 임시 파일에 쓰고, 끝까지 성공했을 때만 완료 목록을 만듭니다. 저장부는 파일 크기·해시·대상·입력·참조를 확인합니다. 배치 하나는 최대 10,000항목이며 작업 간 JSON 전달 크기는 128MiB 이하여야 합니다. 바이트의 16진수 표현도 이 크기에 포함됩니다. 큰 결과는 여러 배치로 나눕니다.

DB 연결과 최종 기록 파일의 쓰기는 주 실행 프로세스 한곳에서 수행합니다. 분석기 하나의 결과 저장 중 오류가 나면 그 분석기의 DB 변경과 기록 추가를 취소합니다. 다른 분석기가 이미 저장한 결과는 유지합니다. 작업 중간에 죽은 분석기의 미완성 배치는 완료 결과로 등록하지 않습니다.

`link_results()`는 양쪽 분석 결과와 커널 자원 목록이 저장된 뒤 실행됩니다. 반환 배치는 근거 기록과 `evidence_links`만 포함할 수 있습니다. 연결 실패 시 연결 단계의 변경만 취소하고, 앞서 저장한 코드·객체·커널 결과는 보존합니다. 관계는 `candidate`, `confirmed`, `rejected`를 구분해야 합니다. 연결 함수가 있다는 이유로 관계를 자동 생성하지 않습니다.

## 실패와 중단

| 상황 | 처리 |
|---|---|
| 런타임 미설치 | 미연결 상태를 저장하고 커널 실행 |
| 모듈 예외·프로세스 강제 종료 | 해당 분석기의 실패와 로그 저장, 다른 분석 계속 |
| 분석 작업 시간 초과 | 해당 작업과 자식 프로세스 종료, `engine_timeout` 기록 |
| Ctrl+C | 실행 중인 작업 종료, 상태 마감, 잠금 파일 해제 |
| 커널 주소 변환 준비 실패 | 커널과 해당 설정을 요구한 읽기에 오류 전달. Core만 쓰는 런타임 분석은 계속 가능 |
| 배치 생성·검증·DB 저장 실패 | 해당 분석기의 미완성 저장 취소, 다른 분석 결과 보존 |
| 후속 결과 연결 실패 | 연결 변경만 취소, 기존 분석 결과 보존 |
| 실행 후 원본 해시 불일치 | 전체 실행을 실패로 기록 |

시간 제한은 개별 작업 프로세스에 적용됩니다. 공통 입력 검사·주소 변환 준비·최종 해시 검사 전체의 시간 제한은 아닙니다. 중단 시 이미 시작한 공통 준비는 종료를 기다린 뒤 읽기 자원을 정리합니다.

Windows에서는 작업 프로세스와 자식을 함께 관리하는 Job Object를 사용합니다. Linux에서는 작업별 프로세스 그룹을 종료합니다. 연결 모듈은 별도 세션으로 빠져나가는 백그라운드 서비스를 만들지 않아야 합니다. Windows 동작 근거는 [Microsoft Job Objects 문서](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)입니다.

## 변경 파일

| 파일 | 역할 |
|---|---|
| `sdk/runner/pipeline.py` | 공통 검사·결과 저장·후속 연결·입력 재검증 |
| `sdk/runner/scheduler.py` | 최대 두 작업 동시 실행, 주소 변환 준비 공유, 실패 수집 |
| `sdk/runner/process_adapter.py` | 등록한 모듈을 별도 프로세스로 실행하고 완료 결과 회수 |
| `sdk/runner/engine_worker.py` | 모듈을 불러와 분석 또는 후속 연결 실행 |
| `sdk/runner/worker_protocol.py` | JSON 입력 전달, 배치 분할·해시·완료 목록 확인 |
| `sdk/runner/process_control.py` | 시간 제한·취소·작업과 자식 프로세스 정리 |
| `sdk/runner/windows_job.py` | Windows 작업 프로세스 묶음 관리 |
| `sdk/runner/registry.py` | 설치된 런타임 연결 모듈 탐색, 중복 등록 거부 |
| `sdk/runner/kernel_adapter.py` | 기존 커널 실행 유지, 완성된 커널 파일만 등록 |
| `sdk/runner/kernel_worker.py` | 작업별 진행 파일 사용, 기존 PyO3 실행 경로 유지 |
| `sdk/memory/read_api.py` | LiME 가상주소가 필요할 때 준비 완료 대기 |
| `sdk/memory/core_reader.py` | 작업 간 전달에 필요한 검증된 Core 항목 제공 |
| `sdk/storage/writer.py` | 후속 연결만 별도 저장·실패 취소 |
| `presentation/terminal.py` | 런타임·커널 진행과 완료 상태를 각각 표시 |

저장 DB의 표 형식과 기존 조회 API는 유지합니다. PyO3의 Rust 코드·ABI·확장은 변경하지 않습니다. 제품 코드의 언어와 분석 대상의 런타임은 별개이며, 후속 런타임 연결의 우선 대상은 Go입니다.
