# 공통 SDK의 역할과 연결 규약

SDK는 입력 검사, 분석 실행, 메모리 읽기, 결과 저장, 저장 자료 조회를 맡습니다. CLI는 명령을 해석해 SDK를 호출하고 받은 자료를 표시합니다. 주고받는 항목과 형식의 약속은 `sdk/contracts.py`에 있습니다.

CLI의 `analyze`는 입력과 결과 경로를 받으면 런타임과 커널 작업을 함께 시작하고 커널의 여섯 분석을 모두 실행합니다. Go 모듈의 연결과 실패 처리 규칙은 [병렬 실행](parallel_execution.md)에 있습니다. 보고 싶은 항목은 `show`에서 고릅니다. Python SDK의 `AnalysisRequest.engines`와 `kernel_submodes`는 연결 시험이나 다른 프로그램의 제한 실행을 위해 남겨 둡니다. 기본값은 CLI와 같으며 CLI에는 분석기·모드 선택 옵션이 없습니다.

| 위치 | 받는 자료와 하는 일 |
|---|---|
| `sdk/ingest/` | 두 수집본을 검사하고 노드·부팅·PID·시작 시각·파일 해시를 기록 |
| `sdk/memory/` | 주소를 실제 파일 위치로 연결하고 확보한 조각·빠진 범위를 반환 |
| `sdk/runner/` | 등록된 분석기를 호출하고 진행·실패·중단·입력 변경을 저장 |
| `sdk/storage/` | 검색할 항목은 SQLite에, 큰 원문은 파일에 보존 |
| `sdk/query/` | 저장 자료에서 조건에 맞는 항목과 원문 위치를 반환 |
| `sdk/recovery.py` | 명시적으로 고른 파일의 바이트를 원본에서 읽어 별도 폴더에 저장 |
| `presentation/` | 표·트리·JSON 출력, 원문 값 보존과 터미널 제어 문자 처리 |
| `kernel_analyzer/` | 커널 구조와 자원에 대한 실제 해석 |

## 기존 커널 코드와 읽기 모듈

커널 코드는 설치 패키지 안에 포함됩니다. 기존 모듈 이름을 유지한 연결 파일이 SDK의 ELF 판독기와 LiME 판독기를 가져옵니다. `DumpCase`의 물리 읽기도 같은 LiME 판독기를 사용합니다.

새 분석기는 `MemoryRouter.read(ReadRequest(...))`를 호출합니다. 기존 커널의 숫자 읽기와 탐색은 같은 공통 판독기의 내부 함수를 직접 사용해 자료 복사를 줄입니다. **기존 커널의 모든 호출을 공개 `MemoryRouter.read()`로 바꾼 구조는 아닙니다.** 같은 읽기 구현을 공유하며 내부 빠른 경로와 공개 응답 변환을 구분합니다.

커널 준비는 실제 덤프의 초기 프로세스와 커널 설명을 검사해 변환 기준을 구합니다. 공개 변환기는 signed `phys_base`, 직접 매핑, 커널 이미지, 4단계·5단계 페이지 표와 1GiB·2MiB 페이지를 다룹니다. 선형 변환 뒤 물리 바이트가 없으면 누락으로 반환합니다. 다른 변환 방법으로 조용히 바꾸지 않습니다.

기존 커널 명령 함수는 출력 스트림 등 프로그램 전체 상태를 바꾸므로 별도 Python 작업에서 실행합니다. 명령은 인자 배열로 전달하며 셸에 조합하지 않습니다. 시간 초과·Ctrl+C 때 작업을 종료하고 상태와 로그를 보존합니다.

프로세스 메모리의 네 검사는 한 커널 작업 안에서 같은 ISF 해석 결과를 재사용합니다. 파일 경로·크기·변경 시각이 바뀌면 다시 읽으며, 작업이 끝나면 보관한 해석 결과를 비웁니다. 각 검사에는 자료 배치의 별도 사본과 새 메모리 판독기를 줍니다. 다른 검사의 읽기 상태나 분석 결과를 가져오지는 않습니다. 분석 전후 입력 해시 검증은 그대로 수행합니다.

## 런타임 분석기 연결

`AnalyzerRegistry`에 이름과 실행 방법을 등록합니다. `run(context, memory, request)`는 `EngineResult`를 반환합니다. 기본 `RuntimeAdapter`는 내장 Go worker를 실행합니다.

1. `context.processes`에서 검증한 Core 입력 ID를 받습니다. PID와 시작 시각을 포함합니다.
2. `memory.read()`와 `query_ranges()`로 바이트와 확보 범위를 읽습니다. 런타임·버전 판별은 런타임 분석기가 담당합니다.
3. 별도 프로세스의 Go 연결 모듈은 전달받은 `request.output_dir` 안에 파일을 저장하고 `detail_files`에 등록합니다. 이 위치는 전체 결과의 `details/runtime/`입니다.
4. 검색용 행은 `summary_records`에 넣습니다. 지원 표는 `sdk/storage/writer.py`의 `TABLES`에 있습니다. 각 행에는 실제 상세 파일과 JSON Pointer를 둡니다.
5. 실패·미지원·일부 누락은 `status`, `errors`, `warnings`에 구분합니다. `goroutines` 배치는 등록된 상세 파일과 검증된 대상을 참조합니다.

새 코드·객체·대상별 관측은 `EngineResult.batches`와 `capabilities`로 제출합니다. `ResultBatch`, `EvidenceRecord`, `CapturedBlob`, `Capability`는 SDK에서 공개합니다. 배치 크기, 검색용 표, 코드 형태·줄별 근거와 검증 범위는 [런타임 전달 규약](runtime_contract.md)에 있습니다. 기본 Go 분석기는 자체 native 판독기로 한 세션을 분석하고 동일 모델에서 배치를 만듭니다.

기존 주소·큰 ID 열은 문자열을 유지합니다. 새 코드 범위·객체·바이트 주소 열은 부호 없는 64비트 값을 8바이트로 저장합니다. SDK 입력은 정확한 정수이고 새 주소 조회는 16진수 문자열입니다. 원래 상세 JSON의 표현은 보존하므로 큰 정수를 포함하는 전용 자료의 소비자는 정밀도를 지키는 파서를 사용해야 합니다.

Core와 커널의 입력 대상 대조는 노드·부팅 정보와 PID·시작 시각·Pod·컨테이너의 확인된 일치에 한정합니다. 런타임 변수·고루틴을 커널 관계에 자동 연결하는 분석은 포함하지 않습니다. `runtime_bridge.json`은 기존 커널이 생성한 조회 자료입니다.

## 저장과 조회

한 결과 폴더가 한 실행입니다. 현재 DB 형식은 `user_version=2`이며 기존 `1`도 자동 변경 없이 조회합니다. 알 수 없는 버전은 거부합니다. 엔진의 색인과 상태는 한 번의 DB 저장 묶음으로 반영합니다. 중간에 오류가 나면 그 묶음을 취소하고 실패를 기록합니다. SQLite WAL로 다른 창에서 진행 상태를 읽을 수 있습니다.

상세 경로는 결과 폴더를 기준으로 저장합니다. 폴더 밖 경로·심볼릭 링크 탈출·미등록 파일은 거부합니다. 상세 파일을 열 때 저장한 SHA-256도 대조합니다. 결과 전체의 외부 인증이나 전자서명 기능은 아닙니다.

`query()`는 덤프를 열지 않습니다. 새 바이트를 확보하는 `read-memory`는 별도 작업이며 원래 입력 해시를 다시 확인합니다. 파일 복구 계획을 조회했다고 원본 내용이 새로 복구되지는 않습니다.

파일 저장은 `from memory_analyzer.sdk import save_file`로 호출합니다. `save_file(output_dir, file_id, destination, *, kernel_dump_dir=None, include_contents=False)`는 목록 ID에 해당하는 복구 계획과 원본 KernelDump를 검증하고 확보한 조각만 새 폴더에 저장합니다. 반환값은 출처·해시·빠진 범위가 담긴 저장 기록입니다. `include_contents=True`이면 각 조각의 앞 256바이트도 반환합니다. 분석 결과와 DB는 수정하지 않습니다. CLI의 `show files ID --save-to 폴더`가 이 함수를 호출하며 일반 `query()`와 분리합니다. 사용법과 구현 이유는 [파일 본문 저장](file_recovery.md)에 있습니다.

추가 읽기는 `from memory_analyzer.sdk import read_memory`로 호출합니다. CLI도 같은 공개 함수를 사용합니다. 저장 결과를 찾을 때는 `QueryFilter`의 `address_space`, `input_id`, `mm_pgd_physical`을 지정할 수 있습니다. 기본 주소 공간은 Core의 `process_virtual`이며 이때 PID 또는 target-id가 필요합니다.

LiME 기반 `physical`, `kernel_virtual`, `user_virtual_via_kernel` 조회는 입력 ID가 필요합니다. 사용자 가상주소는 페이지 표의 물리 시작 주소도 지정합니다. 페이지 표가 다른 같은 주소를 합치지 않으며 PID로 자동 연결하지 않습니다. 이 조건은 저장한 ReadRequest에서 대조하므로 기존 `user_version=1` 결과를 다시 만들 필요가 없습니다.
