# analyze 실행 순서와 전달 데이터

Go 모듈을 연결하면 커널과 함께 실행됩니다. 작업별 대기·실패·저장 방식은 [병렬 실행 규약](parallel_execution.md)에 있습니다.

`analyze`는 입력 위치를 분석 요청으로 묶고, 입력을 검사한 뒤, 런타임 단계와 커널 전체 분석을 실행해 결과를 저장합니다. 보고 싶은 항목은 `show`에서 고릅니다. CLI는 명령과 표시를 맡고 SDK는 실행과 데이터를 관리합니다.

아래 예는 보관 중인 Core 5개와 LiME·ISF를 사용하는 기본 실행입니다. 런타임 단계는 연결되지 않았다는 결과를 반환하고 커널 단계는 여섯 분석을 수행합니다. 이 예의 경로·PID·FD는 실제 입력과 저장 결과에서 가져왔습니다.

## 1. 실행 명령

저장소 폴더에서 PowerShell로 실행합니다. 아래 결과 경로는 실제 실행에 사용한 위치이므로 다시 실행할 때는 새 이름을 지정합니다.

```powershell
.venv\Scripts\kkudrok.exe analyze `
  --kernel-dump dumps/scenario_ghost_kernel_20261108/kernel `
  --pod-manifest dumps/scenario_ghost_kernel_20261108/pod/manifest.json `
  --isf dumps/scenario_ghost_kernel_20261108/symbols/isf.json `
  --out outputs/demo_02
```

분석 종류를 고르는 옵션은 없습니다. 파일·소켓만 보고 싶어도 분석은 한 번 전체 실행하고, 저장된 결과에서 `show files`나 `show sockets`로 필요한 항목을 조회합니다. Core는 manifest 옆에서 찾으므로 이 예에는 별도 Core 폴더 옵션이 필요하지 않습니다.

## 2. CLI가 요청을 만듭니다

`src/memory_analyzer/cli.py`의 `main()`이 `parser().parse_args()`로 명령을 읽습니다. 경로는 Python의 `Path`로, 반복할 수 있는 입력은 목록으로 받습니다. `main()`은 이를 `contracts.py`의 `AnalysisRequest` 형식에 맞게 묶습니다.

전달 항목을 줄여 적으면 다음과 같습니다.

```text
AnalysisRequest
  kernel_dump_dir   = 지정한 kerneldump 폴더
  poddump_manifests = 지정한 manifest 파일 목록
  poddump_core_dirs = 지정한 Core 폴더 목록
  isf_path          = 지정한 isf.json
  output_dir        = 새 결과 폴더
  engines           = (runtime, kernel)
  kernel_submodes   = (relations, network, files, terminal, printk, forensics)
```

CLI는 이 요청과 진행 상태를 받을 `ProgressDisplay`를 `sdk.analyze()`에 넘깁니다. CLI에서 커널 자료를 직접 해석하지는 않습니다.

## 3. SDK가 실행을 준비합니다

호출 순서는 다음과 같습니다. 아래 파일 경로는 모두 `src/` 아래를 기준으로 합니다.

| 순서 | 파일과 호출 | 받는 값과 하는 일 | 다음에 전달하는 값 |
|---|---|---|---|
| 1 | `memory_analyzer/sdk/__init__.py` → `analyze()` | CLI의 분석 요청과 진행 알림 함수를 받음 | 같은 값을 `runner.pipeline.analyze()`에 전달 |
| 2 | `sdk/runner/pipeline.py` → `analyze()` | 실행 전체 순서를 시작 | 요청을 사용할 분석기 목록과 함께 관리 |
| 3 | `sdk/runner/registry.py` → `default_registry()` | kernel·runtime의 실행 코드를 등록 | 분석기 이름으로 실행 코드를 찾을 수 있는 등록 정보 |
| 4 | `sdk/ingest/validate.py` → `validate_request()` | 필수 인자·지원 범위·새 결과 경로를 검사 | 잘못된 요청이면 오류, 올바르면 다음 단계 진행 |
| 5 | `sdk/ingest/context.py` → `build_target_context()` | 실제 수집본 검사를 요청 | `TargetContext`, KernelDump 읽기 준비 정보, Core별 읽기 준비 정보 |
| 6 | `sdk/ingest/validate.py` → `validate_inputs()` | LiME·원장·manifest·ISF·Core를 직접 검사 | 확인한 입력 목록, 대상 목록, 경고 |

5번이 6번을 호출한 뒤 결과를 받아 `TargetContext`를 완성합니다. 이 형식에는 **이번 분석에 쓸 것으로 확인한 실제 정보**가 들어갑니다.

입력 경로만 들어 있던 `AnalysisRequest`와 달리, `TargetContext`에는 노드·부팅 정보, 파일 해시, 프로세스 실행 식별값, 검증한 Core 경로가 들어 있습니다. 파일이 달라졌는지 확인하는 값을 해시라고 합니다.

예를 들어 대상 하나는 다음 값으로 정리됩니다.

```text
target_id       = 19902:58056
host_pid        = 19902
starttime_ticks = 58056
core_input_id   = core:19902:58056
core_path       = .../pod/19902_58056.core
```

`19902`는 실행 중인 프로그램의 번호인 PID입니다. `58056`은 해당 실행의 시작 시각 값입니다. 같은 PID가 나중에 다시 사용될 수 있으므로 두 값을 함께 보관합니다. Pod·컨테이너·노드·부팅 정보도 함께 확인합니다.

## 4. 저장과 메모리 읽기를 준비합니다

`pipeline.analyze()`가 다음을 호출합니다.

1. `sdk/storage/writer.py`의 `StorageWriter(output_dir, context)`가 DB를 만들고 입력 목록과 실행 상태를 기록합니다.
2. `sdk/memory/read_api.py`의 `MemoryRouter(context, case, entries)`가 Core와 LiME 읽기를 준비합니다.
3. 각 Core의 `open_core().read_notes()`로 기본 메모리 기록과 스레드의 저장된 CPU 값을 읽습니다.
4. `details/request.json`, `context.json`, `core_metadata.json`을 저장합니다.

이 기본 Core 정보 읽기는 런타임의 종류·버전·객체를 분석하는 것과 구분됩니다.

진행 알림에는 `inputs_validated`와 함께 Core 대상 5개, 입력 파일 10개, 확인한 PID 목록이 전달됩니다. `presentation/terminal.py`의 `ProgressDisplay.__call__()`이 이 값을 영어 진행 문장으로 표시합니다.

## 5. 커널과 런타임 작업을 함께 시작합니다

`pipeline.analyze()`는 `EngineScheduler.run()`으로 커널과 런타임 작업을 함께 시작합니다. 아래 5~8절은 각 작업의 역할을 나눠 설명한 것이며, 런타임이 끝나야 커널이 시작한다는 순서가 아닙니다. 각 작업은 독립된 메모리 읽기를 사용합니다. 현재 실행 코드는 `sdk/runner/runtime_adapter.py`의 `RuntimeAdapter.run()`입니다.

이 함수가 돌려주는 결과는 다음과 같습니다.

```text
EngineResult
  engine_name = runtime
  status      = unconnected
  warnings    = runtime_pending_integration
```

화면의 `Runtime analysis`에는 `NOT CONNECTED`가 표시됩니다. 런타임·버전·객체·고루틴 분석 결과는 만들지 않습니다.

등록한 분석기의 `run(context, memory, request)`가 같은 `EngineResult` 형식으로 결과를 반환하면 이후 저장·조회 흐름을 사용할 수 있습니다. Go 연결 모듈은 설치 패키지의 `kkudrok.analyzers` 등록 항목으로 연결합니다. SDK 시험에서는 `register_process()`를 사용합니다. 임의 폴더에 파일을 복사한 것만으로 자동 검색하는 기능은 없습니다.

## 6. 커널 주소 변환을 준비합니다

커널 작업은 런타임과 함께 시작합니다. `EngineScheduler`의 공통 준비가 `MemoryRouter.prepare_kernel()`을 호출합니다. 런타임의 Core 분석은 이 준비를 기다리지 않습니다.

이 함수는 ISF의 커널 자료 배치와 덤프의 초기 커널 자료를 확인하고, 메모리 주소를 덤프 파일의 위치로 계산하는 데 필요한 값을 구합니다. 읽기·해석에는 기존 `kernel_analyzer/relations/kernel_io.py`의 `Layout.load()`, `bootstrap()` 등을 사용합니다.

계산한 값은 `KernelTranslationConfig`에 묶어 `details/translation.json`으로 저장합니다.

## 7. 별도 Python 작업에서 커널을 분석합니다

`EngineScheduler`가 `sdk/runner/kernel_adapter.py`의 `KernelAdapter.run(context, memory, request)`를 호출합니다.

이 연결 함수는 `details/kernel_request.json`을 만듭니다. 다른 Python 작업에 넘기는 것은 파일 경로·PID·실행할 분석 이름입니다. CLI는 아래 여섯 이름을 모두 사용합니다.

```text
pids            = [18418, 19638, 19902, 19588, 19236]
kernel_submodes = [relations, network, files, terminal, printk, forensics]
kernel_dump_dir = 검증한 KernelDump 폴더
isf_path        = 검증한 ISF 파일
```

`subprocess.Popen()`이 `sdk/runner/kernel_worker.py`를 별도 Python 작업으로 실행합니다. `TargetContext`나 `MemoryRouter`를 통째로 다른 작업에 넘기지는 않습니다.

이 예에서 실제 호출은 다음 순서입니다.

```text
kernel_worker.main(kernel_request.json)
  → 내부 run("all", ...)
    → kernel_analyzer.cli.main(["all", ...])
      → relations/process_relations.py의 main()
        → _run_cli() → analysis_pipeline.py의 analyze_dump()
      → network/output.py의 main()
      → recovery/file_selection.py의 cli()
      → terminal/recovery.py의 main()
      → system/printk.py의 main()

  → 내부 run("forensics", ...)
    → kernel_analyzer.cli.main(["forensics", ...])
      → 같은 프로세스 실행인지 다시 확인
      → PID마다 forensics/code.py·memfd.py·isolation.py·process_peek.py의 main()
```

먼저 관계 분석에서 프로세스의 식별과 자원 연결을 확인합니다. 식별에 실패한 PID를 제외하고 확인한 대상만 네트워크·터미널 분석에 넘깁니다. 파일 목록과 커널 로그는 노드 전체 범위입니다.

기존 커널 분석은 SDK에 있는 Core·LiME 판독기를 공유합니다. 기존 내부 함수가 판독기를 직접 호출하는 경로도 있으므로 모든 읽기가 `MemoryRouter.read()`를 거치는 것은 아닙니다.

각 분석은 상세 JSON을 저장합니다. `kernel_worker`는 분석별 상태와 결과 파일 위치를 `details/kernel_worker_result.json`으로 돌려줍니다. `partial` 같은 원문 상태는 확보 범위를 나타내며 각 항목의 누락·실패 원인과 함께 보관합니다.

## 8. 원문을 검색 가능한 목록으로 바꿉니다

`KernelAdapter.run()`은 작업 결과를 읽고 `sdk/storage/indexer.py`의 `index_kernel()`을 호출합니다.

`index_kernel()`은 상세 관계 JSON에서 검색에 필요한 행을 만듭니다. 예를 들어 아래 관측이 FD 검색 목록에 들어갑니다.

```text
host_pid      = 19902
fd            = 3
path          = memfd:stealth_agent.bin
file_address  = 0xffff8f5393e31b40
detail_file   = details/kernel/relations.json
json_pointer  = /processes/19902/files/5
```

FD는 프로그램이 연 파일을 구분하는 번호입니다. 이 관측의 실제 FD는 `3`입니다. 원문 목록에서 여섯 번째에 있다는 `/files/5`나 내부 연결 목록의 번호를 FD로 사용하지 않습니다.

`detail_file`은 자세한 내용이 있는 파일이고 `json_pointer`는 그 파일 안에서 해당 내용이 있는 위치입니다. 검색용 행을 보고 원문 근거까지 찾아갈 수 있습니다.

연결 함수는 이 검색 행들과 상세 파일 목록을 `EngineResult`로 묶어 돌려줍니다.

## 9. SDK가 결과를 저장하고 입력을 다시 확인합니다

`pipeline.analyze()`는 분석기마다 `StorageWriter.write_engine_result()`를 호출합니다. 분석기의 검색 행·경고·실패·상태를 함께 저장합니다. 저장 중 오류가 나면 그 묶음을 취소하고 실패를 기록합니다.

각 결과는 완료되는 대로 부모 작업 하나가 저장합니다. 모든 작업이 끝나면 `index_cores()`와 `build_catalog()`가 Core 정보와 조회 목록을 완성합니다. 연결 모듈에 `link_results()`가 있으면 저장된 두 결과를 읽고 근거 사이의 연결을 추가합니다. 이 단계가 실패해도 원래 관측은 남습니다. 마지막으로 입력 10개의 해시를 다시 계산해 분석 전 값과 같은지 확인합니다.

이 예의 저장 목록은 프로세스 5개, FD 25개, 소켓 관측 6개입니다. 스레드 10개는 Core와 커널의 관측 합계이며 고유 스레드 10개라는 뜻은 아닙니다. 전역 파일 목록과 커널 로그도 저장합니다. 런타임 분석은 연결 전이므로 결과를 만들지 않습니다.

최종 `AnalysisResult`에는 실행 ID, 전체 상태, 결과 폴더, 분석기별 상태, 입력 해시 확인 결과가 들어갑니다. 결과는 partial입니다. 관계 분석의 부분 확보, 런타임 미연결, 수집 당시 Core 해시 부재의 한계가 남아 있습니다. 분석 전후 입력 파일의 해시 일치는 확인했습니다.

## 10. CLI가 결과를 표시합니다

반환 경로는 다음과 같습니다.

```text
pipeline.analyze()
  → sdk.analyze()
    → cli.main()
      → presentation/renderers.py의 render()
        → render_analysis()
```

일반 출력은 네 단계의 번호·색·실행 시간과 결과 개수·저장 위치를 보여줍니다. 터미널에서는 실행 중인 줄의 표시가 움직이고, 파일 출력에서는 줄 단위 기록을 남깁니다. 실행이 끝나면 `FINISHED`, 실제 실패는 `FAILED`로 표시합니다. 자료가 덤프에 없다는 이유로 전체 실행을 PARTIAL로 표시하지 않습니다. 읽기 결과의 미수집 범위는 `NOT CAPTURED`로 구분하며 JSON의 확보 범위 기록은 유지합니다. `--json`을 사용하면 같은 분석 결과를 색 코드 없는 JSON으로 반환합니다. 진행 로그는 별도 오류 출력으로 나가며 `--quiet`로 끌 수 있습니다.

이 예의 CLI 종료 코드는 partial을 뜻하는 `2`입니다. 저장 뒤 `show fds --pid 19902 --fd 3 --out <결과 폴더>`로 해당 관측을 다시 조회할 수 있습니다. `show`는 저장된 결과를 읽습니다.
