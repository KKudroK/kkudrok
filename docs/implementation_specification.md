# KKudroK 구현 명세

**공통 SDK와 CLI를 구현하고 기존 커널 분석기를 연결했습니다. 런타임 분석 로직은 포함하지 않았습니다.** 현재 제품은 두 종류의 메모리 수집본을 검사하고, 커널 분석을 실행해 저장한 뒤, 저장 자료에서 필요한 정보를 찾습니다.

병렬 실행과 새 실행 관리 파일별 역할은 [병렬 실행 규약](parallel_execution.md)에 있습니다. 이 문서는 실제 파일의 기능과 입출력 규약을 설명합니다. 새로 만든 SDK, 재사용한 커널 코드, 연결을 기다리는 런타임을 구분합니다. 사용 명령 예시는 [README](../README.md), 연결 원칙은 [SDK 설명](sdk.md)에 있습니다.

대상별 조회와 저장 규격 2의 구현·선택 이유는 [조회·저장 구조](query_storage_design.md), 런타임을 연결할 때의 전달 형식은 [런타임 전달 규약](runtime_contract.md)에 있습니다. 실제 런타임 분석 로직은 병합하지 않았습니다.

실제 `analyze`는 Python 커널 작업 프로세스 안에서 PyO3로 연결한 Rust 확장을 사용합니다. 반복되는 물리 메모리 읽기·4단계 주소 변환·근거 위치 계산을 Rust에서 처리합니다. 구조 해석·입력 검사·저장 규약은 Python이 맡습니다. 파일별 역할과 동일 결과 비교는 [PyO3 구현·성능](pyo3_acceleration.md), 연결 전 측정은 [이전 실행·성능 검증](native_execution_validation.md)에 있습니다.

SDK는 다른 Python 코드에서 호출할 수 있는 공통 기능 묶음입니다. CLI는 터미널에 명령을 입력해 쓰는 도구입니다. Core는 프로세스 메모리 파일, LiME는 커널 메모리 파일이며 ISF는 해당 커널의 자료 배치를 설명하는 파일입니다. 결과를 빨리 찾기 위한 요약 목록을 색인이라고 부릅니다. 파일이 달라졌는지 확인하는 값은 SHA-256 해시입니다. `partial`은 일부 결과만 확보했다는 뜻이고, `unconnected`는 분석기를 아직 연결하지 않았다는 뜻입니다.

## 1. 구현 범위

| 구분 | 실제 동작 |
|---|---|
| 필수 입력 | KernelDump schema 2의 LiME·범위 원장·manifest·해당 ISF와 PodDump schema 2의 manifest·Core |
| 입력 대상 | Linux x86-64. PID·시작 시각·노드·부팅 정보를 보관. 커널 대상 연결은 Pod·컨테이너 일치도 확인 |
| 커널 | 관계, 네트워크, 파일 목록·복구 계획, 터미널, printk, 비런타임 프로세스 검사 연결 |
| 런타임 | 내장 Go 분석기로 Linux x86-64 PodDump를 해석. 정확한 지원 프로필과 검증은 go_runtime_integration.md 참고 |
| 공통 읽기 | Core 가상주소, LiME 물리주소, 커널 가상주소, 명시한 사용자 페이지 표를 이용한 읽기 |
| 저장 | 한 실행당 SQLite DB 한 개와 원문·복구 파일. 입력 해시와 엔진별 상태 포함 |
| 조회 | 필터·페이지 나누기·원문 위치·FD 내용·스레드·로그·기존 커널 트리. 원본 재분석 없음 |
| 추가 읽기 | `read-memory`로 주소를 읽어 결과에 추가. `show files ID --save-to`로 파일 조각을 별도 폴더에 저장. 두 작업 모두 원본 재검증 |
| 후속 연결 | GUI·AI·외부 MCP는 구현하지 않음. 외부 분석 호출 약속만 정의 |

## 2. 폴더 구조

```text
kkudrok/
├─ README.md
├─ pyproject.toml / setup.cfg / MANIFEST.in / .gitignore
├─ native/Cargo.toml / Cargo.lock / src/lib.rs
├─ third_party_protocols.txt / licenses/
├─ .github/workflows/tests.yml
├─ docs/
│  ├─ query_storage_design.md / runtime_contract.md / storage_validation.md
│  ├─ native_execution_validation.md
│  ├─ pyo3_acceleration.md
│  ├─ sdk.md
│  ├─ parallel_execution.md
│  ├─ file_recovery.md
│  ├─ analyze_walkthrough.md
│  ├─ implementation_specification.md
│  ├─ implementation_inventory.json
│  └─ kernel_source_manifest.json
├─ src/
│  ├─ memory_analyzer/
│  │  ├─ __init__.py / __main__.py / cli.py
│  │  ├─ presentation/renderers.py / terminal.py / browse.py / terminal_buffers.py / terminal_style.py / recovery.py
│  │  └─ sdk/
│  │     ├─ __init__.py / contracts.py / engine_contracts.py / util.py / recovery.py
│  │     ├─ ingest/
│  │     ├─ memory/
│  │     ├─ runner/
│  │     ├─ storage/
│  │     ├─ query/
│  │     └─ integrations/
│  └─ kernel_analyzer/
│     ├─ common/ · relations/ · network/ · recovery/
│     ├─ forensics/ · terminal/ · system/
│     ├─ runtime_bridge/ · web_checks/
│     └─ cli.py / links.py
└─ tests/
```

`.venv/`, `build/`, `*.egg-info/`, 캐시는 실행·개발 중 생기는 자료이며 유지보수 소스가 아닙니다. 원본 입력과 분석 결과의 위치는 호출 인자로 지정합니다. `dumps/` 같은 로컬 입력 폴더는 설치 파일에 포함하지 않습니다.

## 3. 공개 호출 규약

| 호출 | 입력 | 반환·보장 |
|---|---|---|
| `sdk.analyze(request, registry=None, progress=None)` | AnalysisRequest, 선택 분석기 등록소·진행 알림 함수 | AnalysisResult. 실행·저장 완료까지 기다림. 새 결과 경로만 허용 |
| `sdk.get_run_status(output_dir)` | 결과 폴더 | QueryResult. 실행·엔진·개수·진행 단계·오류를 반환. 원본 덤프를 열지 않음 |
| `sdk.query(filters)` | QueryFilter | QueryResult. 읽기 전용 DB와 등록된 상세 파일만 조회 |
| `MemoryRouter.read(request)` | 입력 ID·주소 공간·주소·길이·선택 PGD | ReadResponse. 실제 조각과 누락을 분리. 한 번에 최대 16MiB |
| `MemoryRouter.query_ranges(input_id)` | Core 또는 LiME 입력 ID | 확보 범위·권한·원본 파일 위치 또는 원장 상태 |
| `sdk.read_memory(output_dir, request)` | 기존 결과 폴더와 ReadRequest | 원래 입력 해시를 대조하고 추가 읽기를 저장. 일반 query와 분리 |
| `sdk.save_file(output_dir, file_id, destination, *, kernel_dump_dir=None, include_contents=False)` | 목록의 파일 ID·새 저장 폴더·선택 원본 위치 | 원본을 검증해 확보 조각과 저장 기록 반환. 기존 결과·DB는 유지 |

`registry`와 `progress`는 Python 호출 확장입니다. 기본 CLI에서 임의 코드를 문자열로 받아 실행하지 않습니다. 커널 작업은 별도 Python 프로세스에서 실행하며 셸을 거치지 않습니다.

CLI의 `analyze`는 입력 경로와 새 결과 폴더를 받으면 커널과 런타임 작업을 함께 시작하고 커널의 여섯 분석을 모두 실행합니다. CLI에는 `--engines`·`--kernel-modes` 옵션을 두지 않습니다. 저장 후 `show`에서 볼 항목을 선택합니다. SDK의 `AnalysisRequest.engines`와 `kernel_submodes`는 연결 시험·프로그램 호출을 위해 유지하며 기본값은 CLI와 같습니다.

### 공통 자료 형식

| 형식 | 주요 항목 |
|---|---|
| AnalysisRequest | kernel_dump_dir, isf_path, poddump_manifests, poddump_core_dirs, output_dir, engines, kernel_submodes, verify_hashes, clock_ticks, timeout_seconds |
| InputRecord | input_id, input_kind, file_path, sha256, size_bytes, capture_status, 수집 시작·끝 |
| ProcessTarget | target_id=`PID:starttime`, host_pid, starttime_ticks, Pod·컨테이너 정보, core_input_id·경로·해시·수집 상태 |
| TargetContext | 실행 ID, 노드·부팅, 커널/ISF 경로·해시, 입력 목록, 대상 목록, 경고 |
| ReadRequest | input_id, address_space, address, length, mm_pgd_physical |
| DataExtent | 실제 시작 주소·길이·bytes, 입력 ID, 원본 파일 오프셋, 물리주소, 권한, 변환 방법 |
| MissingExtent | 시작 주소·길이·누락 코드·구체적 이유 |
| ReadResponse | 원래 요청, complete/partial/missing, 실제 조각, 누락 조각, 출처 종류 |
| KernelTranslationConfig | init_physical, signed phys_base, direct_base/end, image_end, kaslr_slide, root_pgt_physical, pgtable_levels |
| EngineResult | 엔진 이름·상태·시각, 표별 summary_records, detail_files, errors, warnings |
| QueryFilter | 종류·PID/target/Pod/컨테이너·FD/TID·주소·포트/IP·파일 경로·고루틴 조건·원문 요청·limit/offset·input_id/address_space/mm_pgd_physical |
| QueryResult | 종류·상태·검색 행·전체 일치 수·페이지 범위·상세 자료·오류/제한 |
| AnalysisResult | 실행 ID·전체 상태·결과 경로·엔진별 상태·분석 전후 해시 일치 여부 |

Python의 frozen dataclass로 바깥 필드를 고정합니다. 내부 사전·목록까지 깊게 불변으로 만든 것은 아닙니다. 자료를 받은 확장 분석기는 입력 문맥과 다른 엔진 결과를 수정하지 않아야 합니다.

## 4. 입력 검증과 실행 순서

결과는 새 폴더에 저장합니다. KernelDump 폴더·명시한 Core 폴더·ISF 검색 폴더 안에는 결과를 만들지 않습니다. ISF와 manifest를 개별 파일로 지정하면 같은 상위 폴더의 별도 결과 경로를 사용할 수 있습니다. 입력 파일 자체와 결과 경로가 겹치면 거부합니다.

시작 시각은 커널의 나노초 값을 USER_HZ=100의 정수 값으로 바꿔 정확히 비교합니다. 1틱 가까운 값도 같은 프로세스의 증거로 인정하지 않습니다. 커널 주 식별·Core 연결·DB 색인은 이 기준을 유지합니다.

1. 분석기 이름과 옵션, 필수 입력 경로, 결과 경로를 검사합니다. 입력 안의 결과 경로·이미 존재하는 결과 경로는 거부합니다.
2. 새 폴더를 확보하고 진행 파일과 실행 잠금을 기록합니다.
3. KernelDump manifest·원장의 계수, 물리 구간 순서·범위, LiME 헤더·청크와 SHA-256을 대조합니다.
4. ISF의 기본 자료 크기와 커널 설명을 검사합니다. 커널을 요청했다면 실제 init_task·배너·주소 기준을 찾아 다시 검증합니다.
5. PodDump의 동일 노드·부팅과 프로세스 PID·시작 시각, Core 파일명, 해시, ELF64 ET_CORE, PT_LOAD 위치·겹침·수집 원장, CPU 기록·TID 목록을 검사합니다.
6. 입력·Core 구간·CPU 상태를 저장하고 최대 두 분석기를 함께 실행합니다. Go 연결 모듈은 별도 프로세스를 사용하며, 없는 경우 미연결 상태만 반환합니다.
7. 커널 엔진은 기존 명령을 호출한 뒤 schema 7 등 실제 결과를 공통 색인으로 바꿉니다. 결과 사전의 순서를 FD 번호로 사용하지 않습니다.
8. 각 엔진 결과를 DB 저장 묶음으로 반영합니다. 저장 실패는 해당 묶음을 취소하고 traceback·실패 상태를 기록합니다.
9. 모든 필수 입력의 해시를 다시 계산합니다. 변경이 있으면 다른 분석이 성공했더라도 전체 실패입니다.
10. 최종 요약·상태를 저장하고 읽기 자원과 잠금을 해제합니다.

수집 당시 Core 해시가 없는 입력은 현재 해시를 새 기준으로 남기고 한계를 기록합니다. 부분 수집은 필요한 보존 시각과 확보 범위가 있어야 합니다. 미수집 프로세스·핵심 읽기 실패·미연결을 성공으로 바꾸지 않습니다.

## 5. 저장 형식

새 결과는 SQLite `user_version=2`입니다. 검색 자료는 `analysis.db`, 큰 원문은 `details/`, 직접 읽는 상세 기록은 `records/details.jsonl`, 실제 바이트는 있을 때 `blobs/captured.bin`에 둡니다. 외래 키, WAL, `synchronous=FULL`을 유지합니다. 조회는 규격 1과 2를 읽으며 이전 결과를 자동 변환하지 않습니다.

| DB 표 | 저장 내용 |
|---|---|
| analysis_runs | 실행 상태·시각·노드·부팅·해시 검사 여부 |
| inputs | 실제 입력의 종류·경로·크기·해시·각 수집 시각 |
| engine_runs | 각 엔진의 실행·완료·실패·미연결과 상세 위치 |
| processes | 검색용 프로세스와 Core 입력 대조. matched/kernel_only/core_only/ambiguous |
| kernel_fds | 실제 FD 번호·커널 file/inode/sk 주소·관측 원문·FD 참조 위치 |
| kernel_sockets | 각 분석기의 소켓 관측. 출발/도착 IP·포트·소유 PID·원문 위치 |
| kernel_files_dcache | 파일 목록·복구 상태와 JSONL 행 번호·바이트 위치·길이 |
| kernel_threads | 커널 스레드와 Core CPU 기록. 출처를 구분하며 같은 순간의 값으로 합치지 않음 |
| printk_events | 커널 로그 번호·시간·수준·본문·원문 위치 |
| goroutines | 후속 런타임용 검색 표. 현재 기본 엔진이 자료를 적재하지 않음 |
| diagnostics | 오류·경고·제한의 코드·대상·설명·상세 자료 |
| artifacts | 결과 폴더 기준 상대 경로·자료 종류·크기·SHA-256 |
| memory_reads | 명시적으로 추가한 읽기의 입력·주소 공간·주소·길이·상태·원문 위치 |

위 기존 표의 값과 원문 참조는 유지합니다. 규격 2에는 상세 위치·개별 해시·대상별 항목·기능 상태·자원 보유자·코드·객체·바이트 근거 표를 추가합니다. 전체 목록과 이유는 [저장 표 설명](query_storage_design.md)에 있습니다. 상세 기록은 해당 구간의 해시를 검사하며 기존 원문 조회는 파일 전체 해시를 유지합니다. 새 주소 열은 정확한 8바이트 값이고 기존 주소 열은 TEXT입니다. 외부 전자서명이나 DB 변조 방지 장치까지 제공하는 것은 아닙니다.

## 6. 조회와 표시의 경계

CLI 안내는 영어로 표시하며 색은 `auto/always/never`와 `NO_COLOR`로 제어합니다. `--json`의 표준 출력은 색 코드 없는 구조화 데이터입니다. 진행 출력은 별도 오류 출력이며 `--quiet`로 끌 수 있습니다. 실행 상태는 FINISHED/FAILED, 런타임 미연결은 NOT CONNECTED로 표시합니다. 수집하지 않은 읽기 범위는 NOT CAPTURED로 구분합니다. 화면의 실행 종료와 자료의 확보 범위를 구분하며 JSON의 partial 등 원래 상태값과 종료 코드는 유지합니다. 자세한 진단 문구는 diagnostics 또는 JSON을 명시적으로 요청할 때 표시합니다. 메모리의 일반 출력은 최대 256바이트 미리보기이며 `--json`에는 전체 읽은 값을 반환합니다.


- 기본 show는 전체 대상을 표시합니다. 새 대상별 조회는 process, resource, code, objects, find, capabilities이며 선택 출처 필터를 제공합니다. 기존 summary, processes, fds, sockets, files, threads, printk, goroutines, address, raw_pointer, diagnostics, artifacts, memory_reads도 유지합니다.
- 기본 페이지 크기는 100, 최대 10,000입니다. limit/offset과 전체 일치 수를 반환합니다.
- 검색값은 SQL 매개변수로 전달합니다. 종류에 맞지 않는 필터를 조용히 무시하지 않습니다.
- 일반 query는 원본 경로를 열지 않습니다. address는 같은 입력·주소 공간·주소·길이로 저장한 읽기를 조회합니다. user_virtual_via_kernel은 페이지 표의 물리 시작 주소도 같아야 합니다. Core 조회는 PID/target-id를 사용하고, LiME 조회는 input-id와 space를 사용하며 PID에 자동 귀속하지 않습니다.
- 파일 복구 계획을 읽는 것과 원본 바이트를 새로 복구하는 일은 다릅니다. 새 읽기는 read-memory로 구분합니다.
- 표·트리·터미널 패널은 presentation의 책임입니다. 환경변수·인자·복구 바이트를 자동 마스킹하지 않습니다. 원시 제어 문자를 직접 실행하지 않으며 허용한 색상·글자 꾸밈만 다시 생성합니다.
- Python의 정확한 큰 정수는 그대로 반환합니다. JavaScript 소비자는 큰 정수 정밀도를 지키는 파서 또는 문자열 변환이 필요합니다.

## 7. 새 제품 파일별 기능

아래 경로는 `src/memory_analyzer/` 기준입니다.

| 파일 | 구현한 기능 |
|---|---|
| `__init__.py` | 제품 버전을 정의합니다. |
| `__main__.py` | python -m memory_analyzer 명령을 CLI로 연결합니다. |
| `cli.py` | 명령과 옵션을 검사하고 SDK를 호출합니다. 출력 형식과 종료 코드를 선택합니다. |
| `presentation/__init__.py` | CLI 표시 기능의 묶음을 정의합니다. |
| `presentation/renderers.py` | SDK 결과를 표·관계 트리·JSON으로 표시하고 환경변수 값과 제어 문자를 처리합니다. |
| `presentation/terminal_style.py` | 저장된 SGR을 해석해 허용한 색상·굵기·밑줄·반전만 생성합니다. 제어 문자와 숨김·점멸을 실행하지 않고 줄 접기·UTF-8 조각·구간 공백에서 표시 상태를 처리합니다. |
| `presentation/terminal_buffers.py` | 검증된 PTY 연결과 유효 보관 범위로 입력·출력 통합 패널을 만듭니다. 출력에 있는 입력 줄은 표시에서만 접고 남은 입력은 순서 미확정으로 보존합니다. 바이트 공백·오류·긴 줄·한글 폭과 제어 문자를 처리하며 원문 값은 가리지 않습니다. |
| `presentation/recovery.py` | 소켓의 상태·보유자, 파일/네트워크 조각의 미리보기, 명시적인 파일 저장 결과를 표시합니다. 확보 가능 범위와 저장 완료를 구분합니다. |
| `sdk/recovery.py` | 표시한 파일 ID의 실제 복구 계획을 찾아 입력·상세 파일을 검증하고 별도 폴더에 저장합니다. 저장 전후 원본 해시를 확인하며 분석 DB는 바꾸지 않습니다. |
| `presentation/terminal.py` | 영어 배너·분석기별 독립 진행·상태 색·실행 시간·터미널의 움직이는 표시를 제공합니다. 파일 출력과 quiet에서는 움직임을 끄고, 중단 시 표시 작업도 끝냅니다. |
| `sdk/__init__.py` | analyze, query, get_run_status와 공용 요청·응답 형식을 공개합니다. |
| `sdk/contracts.py` | 입력 요청, 입력 원장, 프로세스 대상, 읽기 조각, 변환 설정, 엔진 결과, 조회 조건·결과를 정의합니다. |
| `sdk/ingest/__init__.py` | 입력 검사 기능의 묶음을 정의합니다. |
| `sdk/ingest/context.py` | 검사한 입력을 TargetContext와 ProcessTarget으로 묶고 각 수집 시각을 따로 보관합니다. |
| `sdk/ingest/validate.py` | 실제 schema 2 입력·해시·수집 범위·동일 노드/부팅·PID/시작 시각·CPU 기록과 출력 경계를 검사합니다. |
| `sdk/integrations/__init__.py` | 선택 외부 분석기의 호출 약속만 정의합니다. 외부 서비스·서버·도구를 실행하지 않습니다. |
| `sdk/memory/__init__.py` | 공통 읽기 기능의 묶음을 정의합니다. |
| `sdk/memory/core_reader.py` | Core 판독 결과를 공통 DataExtent·MissingExtent 응답으로 바꾸고 구간 목록을 제공합니다. |
| `sdk/memory/elf_backend.py` | 기존 Core 판독기를 공유 위치로 옮겼습니다. ELF 헤더·PT_LOAD·PT_NOTE·수집 원장을 읽고 겹침·누락·PID 오류를 검사합니다. |
| `sdk/memory/kernel_translator.py` | 커널·사용자 가상주소를 직접 매핑 또는 4/5단계 페이지 표로 물리주소에 연결합니다. |
| `sdk/memory/lime_reader.py` | LiME 바이트와 KernelDump 범위 원장을 함께 사용해 수집된 조각과 누락 이유를 반환합니다. |
| `sdk/memory/native_backend.py` | Rust 확장을 선택하고 버전·최적화 빌드 여부·실제 파일 해시·호출 횟수를 기록합니다. 확장이 없을 때만 기본 Python 읽기로 돌아갑니다. |
| `sdk/memory/physical_io.py` | 기존 LiME 판독기를 공유 위치로 옮겼습니다. 읽기 전용 mmap, 물리 구간 검색과 작은 정수 읽기를 제공합니다. |
| `sdk/memory/read_api.py` | 입력 ID와 주소 공간에 맞는 판독기를 선택합니다. 읽기 크기를 검사하고 실제 커널 준비 결과로 변환기를 설정합니다. |
| `sdk/memory/saved_read.py` | read-memory의 명시적 추가 읽기를 수행합니다. 원래 입력 해시를 재검사하고 읽기 원문과 DB 색인을 추가합니다. |
| `sdk/query/__init__.py` | 저장 결과 조회 기능의 묶음을 정의합니다. |
| `sdk/query/recovery.py` | 소켓 관측에 노드 PID·프로세스명·FD를 연결하고, 등록된 복구 파일의 크기·해시를 확인해 제한 미리보기를 반환합니다. 원본 덤프를 열지 않습니다. |
| `sdk/query/goroutines.py` | 저장된 고루틴을 ID·상태로 조회하는 함수입니다. 런타임 미연결이면 unconnected를 반환합니다. |
| `sdk/query/reader.py` | 규격 1·2를 자동 변경 없이 읽고 기존 검색·근거·추가 읽기 조회와 새 대상 화면을 연결합니다. 전체 원문 또는 기록별 해시를 검증합니다. |
| `sdk/runner/__init__.py` | 분석 실행 기능의 묶음을 정의합니다. |
| `sdk/runner/kernel_adapter.py` | 포함된 커널 분석기를 별도 Python 작업에서 실행합니다. 시간 제한·작업 종료·로그·색인 생성을 처리합니다. |
| `sdk/runner/kernel_worker.py` | 기존 커널 명령을 범위별로 실행합니다. 네트워크의 PID 범위를 먼저 확인하고 모듈별 상태·원문 위치를 저장합니다. 프로세스 메모리 검사 동안 ISF 준비를 재사용하며 작업 종료 때 비웁니다. |
| `sdk/runner/pipeline.py` | 입력 검사 뒤 분석기를 함께 시작하고, 완료 결과를 한곳에서 저장한 뒤 원본을 재검증합니다. 오류·중단·부분 완료를 기록합니다. |
| `sdk/runner/scheduler.py` | 커널·런타임 작업을 함께 관리하고, 커널 주소 변환 준비를 한 번만 수행합니다. 완료·실패 결과를 부모 저장 작업에 전달합니다. |
| `sdk/runner/process_adapter.py` | 설치한 연결 모듈을 별도 프로세스로 실행하며 입력과 완성된 결과 묶음을 파일로 주고받습니다. |
| `sdk/runner/engine_worker.py` | 모듈의 run 또는 선택적 link_results를 호출합니다. 별도 읽기와 전용 결과 폴더를 사용하고 완성된 결과만 전달합니다. |
| `sdk/runner/worker_protocol.py` | 검증된 입력과 결과를 JSON으로 전달합니다. 결과 묶음 크기·해시·파일 경계를 검사하고 끝까지 완료된 목록만 공개합니다. |
| `sdk/runner/process_control.py` | 시간 제한·취소·비정상 종료를 확인하고 분석 작업과 하위 작업을 정리합니다. |
| `sdk/runner/windows_job.py` | Windows Job Object로 분석 작업과 자식 프로세스의 수명을 함께 관리합니다. |
| `sdk/runner/registry.py` | 분석기 이름과 실행 방법을 등록·조회합니다. 중복·미등록 이름을 거부합니다. |
| `sdk/runner/runtime_adapter.py` | 기존 ProcessAdapter로 내장 GoAdapter를 실행합니다. 대상별 원본 계층 JSON과 SDK 배치를 저장합니다. |
| `sdk/storage/__init__.py` | 저장 기능과 SQL 자원의 묶음을 정의합니다. |
| `sdk/storage/indexer.py` | 실제 schema 7 FD 참조와 관측값을 검색 행으로 변환합니다. Core CPU 기록, 네트워크, 파일 JSONL, printk 색인을 구성합니다. |
| `sdk/storage/schema.sql` | 검색·실행·입력·오류·원문·추가 읽기를 위한 13개 표와 검색 색인을 정의합니다. |
| `sdk/engine_contracts.py` | 분석기 배치·상세 기록·원시 바이트·기능 상태의 전달 규약과 정확한 64비트 주소를 정의합니다. |
| `sdk/storage/schema_v2.sql` | 기존 표를 유지하며 상세 참조·대상 관측·자원 소유·코드·객체·바이트·기능 상태와 검색 색인을 추가합니다. |
| `sdk/storage/records.py` | 상세 JSONL과 실제 바이트를 붙여 쓰고 기록별 해시·위치·길이를 저장합니다. 예외 시 붙인 바이트를 되돌리고 조회 시 해당 구간을 검증합니다. |
| `sdk/storage/catalog.py` | 저장된 커널·Core 원문을 대상별 항목·자원·코드 검사 목록으로 연결하고 기존 파일 JSONL의 행별 해시를 색인합니다. |
| `sdk/storage/batch_validation.py` | 런타임 전달 자료의 입력·대상·분석기 소유권·코드와 관계 참조·지원 상태를 검증합니다. |
| `sdk/query/browse.py` | 규격 1·2의 대상별 화면, 출처 필터, 코드 형태·객체·자원·이름 검색을 읽기 전용으로 제공합니다. |
| `presentation/browse.py` | 대상별 결과를 영어 표와 짧은 상세 미리보기로 표시하며 생략·출처·생성 코드를 구분합니다. |
| `sdk/storage/writer.py` | 열 검사를 재사용하고 행을 묶어 삽입합니다. 배치·파일 fsync·트랜잭션·최종 기록 목록과 상태를 관리합니다. |
| `sdk/util.py` | 해시·안전한 경로·JSON Pointer·원자적 JSON 저장과 제한된 버퍼의 엄격한 JSON 읽기를 제공합니다. |

## 8. 포함한 커널 파일별 기능

아래 경로는 `src/kernel_analyzer/` 기준입니다. **기존 커널 분석 코드를 재사용한 부분**입니다. 새 SDK가 이 모든 의미 분석 로직을 새로 작성한 것으로 보지 않습니다. 공유 읽기 연결을 위해 common/capture.py, common/core_reader.py, relations/kernel_io.py를 조정했습니다. forensics/shared.py와 relations/kernel_io.py는 같은 ISF를 반복 해석하는 비용도 줄입니다. 원본 저장소의 파일별 해시와 연결 후 해시는 kernel_source_manifest.json에 있습니다.

| 파일 | 기능 |
|---|---|
| `__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `__main__.py` | 이 분석 묶음을 python -m 명령으로 실행하는 진입점입니다. |
| `cli.py` | 관계·네트워크·파일·터미널·커널 로그·프로세스 검사 모드를 실행하고 상태·로그·결과 위치를 묶습니다. |
| `common/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `common/capture.py` | KernelDump 원장·헤더·청크 해시를 검증합니다. 물리 바이트 읽기는 SDK의 공유 LiME 판독기로 연결했습니다. |
| `common/core_reader.py` | 기존 import 경로를 유지하면서 SDK의 공유 ELF/Core 판독기를 공개합니다. |
| `common/fd_records.py` | 프로세스·스레드가 관측 당시 가진 FD 표와 파일 참조를 읽습니다. |
| `common/file_identity.py` | 경로 이름 대신 같은 덤프의 파일 자원 참조를 비교하고 복구 상태를 구분합니다. |
| `common/limits.py` | 분석의 개수·바이트 제한과 관련 옵션을 정의합니다. |
| `common/linux.py` | ISF 자료형, 커널 객체 필드, x86-64 주소 변환과 공통 Linux 접근 기능을 제공합니다. |
| `common/output.py` | 입력이나 이전 결과를 덮어쓰지 않는 텍스트 저장 기능입니다. |
| `common/provenance.py` | 소스 해시와 입력 출처를 기록하고 캐시 경로를 선택합니다. |
| `common/socket_payload.py` | TCP·UDP·UNIX 소켓의 실제 내용 범위를 계산합니다. |
| `common/vma_records.py` | 프로세스의 가상 메모리 구간과 파일 매핑 정보를 읽습니다. |
| `forensics/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `forensics/code.py` | 실행 가능한 메모리 구간의 변경 흔적과 익명 실행 구간을 검사합니다. |
| `forensics/isolation.py` | 프로세스의 namespace·마운트·자격·seccomp 상태를 호스트 기준과 비교합니다. |
| `forensics/memfd.py` | 메모리 기반 파일인 memfd의 FD·매핑·보관 참조를 따라갑니다. |
| `forensics/process_peek.py` | 커널에서 확인한 주소를 바탕으로 인자·CPU 상태·프로세스 메모리를 읽습니다. 런타임 의미 분석은 아닙니다. |
| `forensics/shared.py` | 프로세스 검사에 필요한 대상·FD·경로·페이지 캐시·읽기 근거를 제공합니다. 한 작업의 ISF 해석을 재사용하고 검사마다 자료 배치 사본과 새 판독기를 만듭니다. |
| `links.py` | 동일 덤프의 실제 커널 자원 주소를 기준으로 관측 결과를 연결합니다. |
| `network/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `network/__main__.py` | 이 분석 묶음을 python -m 명령으로 실행하는 진입점입니다. |
| `network/application.py` | 확보한 연속 바이트에서 HTTP·DNS·HTTP/2 형태와 적용 범위를 해석합니다. |
| `network/compatibility.py` | ISF에 네트워크 해석에 필요한 필드가 있는지 점검합니다. 실제 분석 성공과 구분합니다. |
| `network/cri_schema.json` | CRI gRPC 메시지의 필드 정의입니다. |
| `network/grpc.py` | 연속 HTTP/2 바이트의 HPACK·gRPC·CRI 자료를 제한 범위 안에서 해석합니다. |
| `network/hpack_tables.json` | HPACK 정적 테이블과 Huffman 해석 표입니다. 설치 파일에 반드시 포함합니다. |
| `network/kernel_protocols.py` | 커널 Netlink 메시지와 AF_PACKET 관측 자료를 해석합니다. |
| `network/netlink_details.py` | Netlink 세부 항목·숫자·구조의 정의를 적용합니다. |
| `network/netlink_registry.py` | 동일 덤프의 Generic Netlink 등록 정보를 찾아 동적인 번호를 실제 이름과 대조합니다. |
| `network/netlink_schema.json` | Netlink 메시지·속성 해석에 쓰는 정의입니다. |
| `network/netlink_semantics.json` | Netlink 종류별 해석과 의미를 연결하는 정의입니다. |
| `network/output.py` | 네트워크 관측·본문·프로토콜 해석·오류를 evidence.json과 관련 파일에 저장합니다. |
| `network/packet_ring.py` | TPACKET 링에 남은 송수신 바이트와 위치를 복원합니다. |
| `network/scan.py` | 네트워크 입력·대상·ISF를 준비하고 분석을 실행합니다. |
| `network/socket_queues.py` | 소켓 큐·패킷 조각과 TCP 순서를 읽습니다. 공백과 겹침을 구분합니다. |
| `network/terminal.py` | 저장된 네트워크 근거를 터미널에서 보여 주는 기존 표시 기능입니다. |
| `network/text.py` | 확보한 문자열 바이트의 문자 인코딩과 표시 가능성을 검사합니다. |
| `network/tls.py` | 수집된 TLS 문맥과 레코드 후보를 해석하고 확보한 키에 따른 인증 검증·복호화를 시도합니다. |
| `recovery/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `recovery/__main__.py` | 이 분석 묶음을 python -m 명령으로 실행하는 진입점입니다. |
| `recovery/candidates.py` | 이미 발견한 inode·XArray 참조에서 제한된 후보 바이트를 읽습니다. |
| `recovery/cli.py` | 파일 목록·선택 저장·FD/VMA 검증 명령을 연결합니다. |
| `recovery/file_process_links.py` | 복구 파일과 실제 프로세스 참조의 연결 근거를 검사합니다. |
| `recovery/file_selection.py` | 복구 가능 목록을 제공하고 선택한 파일의 확보 구간만 저장합니다. SDK가 검증한 선택 기록·상세 읽기·저장 후 입력 검사도 받아 같은 복구 로직을 재사용합니다. |
| `recovery/mapped_file_recovery.py` | 프로세스의 파일 매핑에서 남은 파일 바이트를 복구합니다. |
| `recovery/page_cache.py` | inode·페이지 캐시를 따라 실제 남아 있는 파일 내용을 읽습니다. |
| `recovery/recover_files.py` | 페이지 캐시·매핑·후보 복구를 통합합니다. 개별 파일을 생략한 스캔 결과는 전체 상세를 JSONL에 보존하고 목록의 행·위치로 연결합니다. |
| `recovery/verification.py` | 복구 계획과 저장한 조각을 원래 물리 바이트와 대조합니다. |
| `relations/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `relations/analysis_contracts.py` | 관계 분석 단계가 주고받는 입력·출력 형식을 정의합니다. |
| `relations/analysis_pipeline.py` | 선택 프로세스의 관계 분석을 실행하고 읽기 수명·내용 복원·단계 결과를 관리합니다. |
| `relations/kernel_io.py` | ISF 필드·커널 준비·주소 변환·내용 읽기 예산을 관리합니다. 파일 읽기와 해석된 ISF의 검증·변환을 나누며 SparseLime는 SDK 공유 판독기를 사용합니다. |
| `relations/memory_context.py` | 가상주소 공간·매핑 보유자와 선택적 실제 물리 공유를 읽습니다. |
| `relations/network_topology.py` | 네트워크 공간·인터페이스·이웃 캐시·TCP 표의 관측 정보를 읽습니다. |
| `relations/process_accounting.py` | 커널에 남은 입출력 계상·자격 정보 등 프로세스 문맥을 읽습니다. |
| `relations/process_activity.py` | 현재 커널 호출·인자·스택·대기 대상·사용자 버퍼를 근거와 연결합니다. |
| `relations/process_execution.py` | 실행 파일 배경·보존된 매핑·확인된 ptrace 참조를 조사합니다. |
| `relations/process_files.py` | 파일·경로·FD 보유자·파일 매핑을 읽고 공유 참조를 구성합니다. |
| `relations/process_identity.py` | PID·스레드·cgroup·Pod·컨테이너를 읽고 PodDump 수집 기록과 대조합니다. |
| `relations/process_network.py` | 소켓·통신 상대·NAT 관측과 소켓 내용의 출처를 연결합니다. |
| `relations/process_output.py` | schema 7 원문을 만들고 FD·자원·스레드·내용·관계 조회와 기존 트리 표시를 제공합니다. |
| `relations/process_pending.py` | 일반 FD 표 밖에 남은 파일·IPC·등록 자원 참조를 읽습니다. |
| `relations/process_relations.py` | 프로세스 관계 분석의 기존 공개 명령·진입 함수를 제공합니다. |
| `relations/syscall_arguments.py` | 시스템 호출의 형식별 인자와 실제 자원 연결을 해석합니다. |
| `relations/syscall_arguments_x86_64.json` | 시스템 호출의 인자 형식·조건 정의입니다. |
| `relations/syscall_catalog.py` | x86-64 시스템 호출 번호·이름 표를 조회하고 원본 표에서 생성합니다. |
| `relations/syscall_schema.py` | Linux 선언에서 시스템 호출 인자 정의를 재생성합니다. |
| `relations/syscall_x86_64.json` | x86-64 시스템 호출 번호와 이름 정의입니다. |
| `relations/vfs_dcache.py` | dentry 캐시와 마운트 공간에서 파일 참조·경로를 조사합니다. |
| `runtime_bridge/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `runtime_bridge/bridge.py` | 기존 커널 원문의 프로세스·FD·주소·호출을 구조화해 조회합니다. 새 런타임 분석기를 실행하지 않습니다. |
| `system/__init__.py` | 커널 전체 상태 분석 묶음을 정의합니다. |
| `system/printk.py` | 커널 링버퍼에 남은 printk 기록을 지원 형식에 따라 복원합니다. |
| `terminal/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `terminal/__main__.py` | 이 분석 묶음을 python -m 명령으로 실행하는 진입점입니다. |
| `terminal/recovery.py` | TTY·PTY·가상 터미널의 남은 바이트와 출처를 복원합니다. |
| `terminal/support.py` | 터미널별 구조·링 버퍼 순서·누락 처리와 관련 읽기를 제공합니다. |
| `web_checks/__init__.py` | 이 폴더의 분석 기능을 Python 패키지로 묶습니다. |
| `web_checks/code.py` | 과거 명령 이름을 forensics의 같은 기능으로 연결하는 호환 파일입니다. |
| `web_checks/isolation.py` | 과거 명령 이름을 forensics의 같은 기능으로 연결하는 호환 파일입니다. |
| `web_checks/memfd.py` | 과거 명령 이름을 forensics의 같은 기능으로 연결하는 호환 파일입니다. |
| `web_checks/shared.py` | 과거 이름의 도움 함수를 유지보수 중인 forensics 구현으로 연결합니다. |

## 9. 설정·문서·검사 파일

| 파일 | 기능 |
|---|---|
| pyproject.toml | Python 버전·설치 명령·개발 의존성·PyO3 배포용 빌드·SQL/JSON 포함 규칙·pytest/ruff 설정 |
| setup.cfg | Python 3.11 이상에서 공유하는 확장 규약(abi3)을 wheel 이름에 기록 |
| native/Cargo.toml | Rust 확장 이름·PyO3 의존성·배포용 최적화 설정 |
| native/Cargo.lock | Rust 의존성 버전을 고정하여 다른 설치에서도 같은 조합을 사용 |
| native/src/lib.rs | 검증된 LiME 읽기·4단계 주소 변환·반복 읽기 저장·근거 위치 계산과 PyO3 연결 |
| MANIFEST.in | 소스 배포 파일에 문서·테스트 준비 코드·SQL·JSON·CI 구성을 포함 |
| third_party_protocols.txt | 커널 분석기가 사용하는 외부 프로토콜 자료의 원래 출처·저작권·이용 조건을 보존 |
| licenses/Apache-2.0.txt | Kubernetes CRI 자료의 원래 이용 조건 전문 |
| licenses/BSD-3-Clause.txt | Linux 네트워크 명세 자료의 원래 이용 조건 전문 |
| licenses/GPL-2.0.txt | Linux UAPI 자료가 참조하는 원래 이용 조건 전문 |
| licenses/Linux-syscall-note.txt | Linux UAPI 자료의 시스템 호출 예외 조건 전문 |
| licenses/native_*_licenses.txt | Cargo.lock에 고정한 Rust 라이브러리와 빌드 의존성 20종의 원래 저작권·이용 조건 |
| .gitignore | 캐시·가상환경·결과·덤프 등 Git 제외 규칙. tests/는 포함 가능 |
| .github/workflows/tests.yml | Windows/Linux와 Python 3.11/3.14에서 테스트·정적 검사·설치 파일 빌드를 실행 |
| README.md | 설치, 필수 입력, CLI/SDK 예시, 상태와 한계 |
| docs/sdk.md | 공통 읽기 공유 방식·런타임 연결 규약·저장 경계 |
| docs/analyze_walkthrough.md | 실제 입력·PID·FD로 analyze의 파일·함수 호출 순서와 전달 데이터를 설명 |
| docs/implementation_specification.md | 이 구현 명세 |
| docs/implementation_inventory.json | 도구가 읽기 쉬운 파일별 역할·출처 목록 |
| docs/file_recovery.md | show 파일 저장 사용법, 입력 검증과 구현 파일별 역할 |
| docs/kernel_source_manifest.json | 참조 커널 소스의 커밋·파일 해시와 공유 읽기 변경 해시 |
| docs/pyo3_acceleration.md | 실제 Rust 호출 경로·동일 결과 검사·전체 분석 성능과 남은 범위 |
| tests/conftest.py | 작은 가상 Core·LiME·ISF·manifest와 시험용 엔진 생성 |
| tests/test_ingest.py | 노드/부팅·해시·경로·수집 범위·중복 실행·별도 Core 경로·작업 루트 입력 파일 검사 |
| tests/test_memory.py | 누락 구간·범위 제한·4/5단계 페이지 표·큰 페이지·부호 있는 변환 검사 |
| tests/test_native.py | Python/Rust의 반환 바이트·근거·오류 대조, 누락 페이지·큰 페이지·입력 해시·배포 오류 검사 |
| tests/test_pipeline_query.py | 실행 실패·중단·해시 변경·저장 취소·원본 없는 조회·공개 추가 읽기·주소 공간/페이지 표 구분·CLI 원문 값 보존 검사 |
| tests/test_indexer.py | 실제 FD 번호·개별 관측 우선·PID 재사용·시작 시각의 세 경로 일치·네트워크 필드·필터 검사 |
| tests/test_presentation.py | 색 정책·JSON 분리·빈 결과·런타임 안내·영어 트리와 원문 보존·메모리 미리보기·경로 인용 검사 |
| tests/test_optimization.py | 빈 파일·여러 버퍼 경계의 전체 해시, 입력 변경과 읽기 실패, 압축 ISF·해석 재사용·검사별 사본·변경 감지·예외 후 정리 검사 |
| tests/test_storage.py | DB 버전·읽기 전용 접근·JSON Pointer 이스케이프 검사 |

## ISF 준비 재사용과 추가 검사

`src/kernel_analyzer/common/isf.py`는 커널 작업 하나에서 같은 ISF JSON의 반복 해석을 줄입니다. 관계 분석의 각 준비 함수는 이 자료를 읽고 완성한 자료 배치의 독립 사본을 받습니다. 한 파일만 보관하고 파일 변경·예외·작업 종료를 처리합니다. 기존 커널 버전 규칙·원본 해시 검사·Rust 처리 범위는 유지합니다.

`tests/test_followup.py`는 압축 ISF·작업 간 분리·변경 감지·정확한 LiME 파일 선택·프로세스 목록의 출처와 페이지 범위를 검사합니다. `tests/test_saved_views.py`는 유효 터미널 범위·잘못된 PTY 연결·UTF-8 조각·제어 문자·표시 폭·원문 값·복구 파일 해시와 등록 경로·소켓 보유자 표시를 검사합니다.

`tests/test_terminal_style.py`는 기본/밝은/256색/RGB, 초기화, 줄 접기·조각 경계·누락 뒤 색 분리, 화면 삭제·클립보드·숨김 제어 차단, 입력 선택, 기본 요약의 시각 생략과 Pod UID 대체 표시를 검사합니다. 이 표시 변경은 분석·저장·PyO3 코드를 바꾸지 않습니다.
